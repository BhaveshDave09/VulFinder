type BadgeTone = "neutral" | "accent" | "hypothesis" | "verified" | "critical";

interface StatusBadgeProps {
  label: string;
  tone?: BadgeTone;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral:
    "border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] text-[var(--vf-text-secondary)]",
  accent: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  hypothesis: "border-purple-500/30 bg-purple-500/10 text-purple-300",
  verified: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  critical: "border-rose-500/30 bg-rose-500/10 text-rose-300",
};

export function StatusBadge({ label, tone = "neutral" }: StatusBadgeProps) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${TONE_CLASSES[tone]}`}
    >
      {label}
    </span>
  );
}
