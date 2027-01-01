import type { ReactNode } from "react";

interface CardProps {
  title: string;
  description?: string;
  badge?: ReactNode;
  children?: ReactNode;
}

export function Card({ title, description, badge, children }: CardProps) {
  return (
    <section
      className="rounded-[var(--vf-radius-lg)] border border-[var(--vf-border)] bg-[var(--vf-surface)] p-5"
      aria-label={title}
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-[var(--vf-text-primary)]">{title}</h2>
          {description ? (
            <p className="mt-1 text-sm text-[var(--vf-text-secondary)]">{description}</p>
          ) : null}
        </div>
        {badge}
      </div>
      {children ? <div className="mt-4">{children}</div> : null}
    </section>
  );
}
