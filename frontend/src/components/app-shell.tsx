import Link from "next/link";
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
          <Link href="/" className="flex items-center gap-3">
            <span className="h-2.5 w-2.5 rounded-full bg-[var(--vf-accent)]" aria-hidden="true" />
            <span className="text-lg font-semibold tracking-tight">{env.appName}</span>
            <StatusBadge label="Phase 3" tone="accent" />
          </Link>
          <nav className="flex items-center gap-4 text-sm text-[var(--vf-text-secondary)]">
            <Link href="/dashboard" className="hover:text-[var(--vf-text-primary)]">
              Dashboard
            </Link>
            <Link href="/login" className="hover:text-[var(--vf-text-primary)]">
              Sign in
            </Link>
            <Link
              href="/register"
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-3 py-1.5 font-medium text-slate-950 hover:bg-[var(--vf-accent-hover)]"
            >
              Get started
            </Link>
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-10">{children}</main>
    </div>
  );
}
