import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import { env } from "@/lib/env";

const LIFECYCLE_STAGES = [
  {
    label: "Deterministic Scan",
    tone: "accent" as const,
    description: "Reproducible output from pinned static, dependency, secret, or dynamic scanners.",
  },
  {
    label: "AI Hypothesis",
    tone: "hypothesis" as const,
    description: "Untrusted agent reasoning linked to evidence; never auto-promoted to confirmed.",
  },
  {
    label: "Confirmed Vulnerability",
    tone: "critical" as const,
    description: "Validated by deterministic reproduction or authorized human security review.",
  },
  {
    label: "Human-Approved Fix",
    tone: "neutral" as const,
    description: "Proposed remediation explicitly reviewed and approved before merge.",
  },
  {
    label: "Verified Remediation",
    tone: "verified" as const,
    description: "Re-scanned after patching with recorded verification evidence.",
  },
];

export default function HomePage() {
  return (
    <div className="space-y-8">
      <section className="space-y-2">
        <h1 className="text-3xl font-semibold tracking-tight">{env.appName} Workspace</h1>
        <p className="max-w-2xl text-sm text-[var(--vf-text-secondary)]">
          Project scaffolding is complete. API client is configured for{" "}
          <code className="rounded bg-[var(--vf-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--vf-accent)]">
            {env.apiBaseUrl}
          </code>
          . Product modules will be implemented in subsequent phases.
        </p>
      </section>

      <div className="grid gap-4 md:grid-cols-2">
        <Card
          title="Monorepo Services"
          description="Modular architecture separating scanning, AI reasoning, API, and UI."
          badge={<StatusBadge label="Scaffolded" tone="verified" />}
        >
          <ul className="space-y-1.5 font-mono text-xs text-[var(--vf-text-secondary)]">
            <li>frontend/ — Next.js App Router + Tailwind CSS</li>
            <li>backend/ — FastAPI (/api/v1)</li>
            <li>agents/ — Hypothesis-only AI agent contracts</li>
            <li>security_engine/ — Deterministic scanner adapters</li>
            <li>workers/ — Background job worker entrypoint</li>
            <li>shared/ — Provenance & lifecycle contracts</li>
          </ul>
        </Card>

        <Card
          title="Phase 2 Scope"
          description="Intentional boundaries for this scaffolding milestone."
          badge={<StatusBadge label="No features yet" tone="neutral" />}
        >
          <ul className="space-y-1.5 text-sm text-[var(--vf-text-secondary)]">
            <li>API versioning & centralized error handling</li>
            <li>Structured JSON logging & Pydantic settings</li>
            <li>Docker Compose stack with health checks</li>
            <li>ESLint, Prettier, Ruff, mypy, and pytest</li>
          </ul>
        </Card>
      </div>

      <Card
        title="Finding Provenance & Trust Boundaries"
        description="Core lifecycle stages modeled in shared/ to keep unverified AI output isolated from confirmed results."
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {LIFECYCLE_STAGES.map((stage) => (
            <div
              key={stage.label}
              className="rounded-[var(--vf-radius-md)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] p-3.5"
            >
              <StatusBadge label={stage.label} tone={stage.tone} />
              <p className="mt-2 text-xs leading-relaxed text-[var(--vf-text-secondary)]">
                {stage.description}
              </p>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
