import type { ReactNode } from "react";

interface AuthCardProps {
  title: string;
  subtitle: string;
  children: ReactNode;
  footer?: ReactNode;
}

export function AuthCard({ title, subtitle, children, footer }: AuthCardProps) {
  return (
    <div className="mx-auto max-w-md py-6">
      <div className="rounded-[var(--vf-radius-lg)] border border-[var(--vf-border)] bg-[var(--vf-surface)] p-7 shadow-xl">
        <h1 className="text-xl font-semibold tracking-tight text-[var(--vf-text-primary)]">
          {title}
        </h1>
        <p className="mt-1.5 text-sm text-[var(--vf-text-secondary)]">{subtitle}</p>
        <div className="mt-6">{children}</div>
        {footer ? (
          <div className="mt-6 border-t border-[var(--vf-border)] pt-4 text-sm text-[var(--vf-text-secondary)]">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}
