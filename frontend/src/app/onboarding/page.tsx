"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { AuthCard } from "@/components/auth/auth-card";
import { apiClient, ApiClientError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function OnboardingPage() {
  const router = useRouter();
  const { session, loading, refresh } = useAuth();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!loading && !session) {
      router.replace("/login");
    }
  }, [loading, session, router]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await apiClient.createOrganization({
        name,
        description: description.trim() || undefined,
      });
      await refresh();
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not create organization.");
    } finally {
      setSubmitting(false);
    }
  }

  if (loading || !session) {
    return null;
  }

  return (
    <AuthCard
      title="Create your organization"
      subtitle="Every project, target, scan, finding, and audit log is isolated inside an organization boundary."
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error ? (
          <div
            role="alert"
            className="rounded-[var(--vf-radius-sm)] border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-300"
          >
            {error}
          </div>
        ) : null}

        <label className="block space-y-1.5 text-sm">
          <span className="text-[var(--vf-text-secondary)]">Organization name</span>
          <input
            type="text"
            required
            minLength={2}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Acme Security"
            className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
          />
        </label>

        <label className="block space-y-1.5 text-sm">
          <span className="text-[var(--vf-text-secondary)]">Description (optional)</span>
          <textarea
            rows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
          />
        </label>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)] disabled:opacity-60"
        >
          {submitting ? "Creating organization..." : "Create organization"}
        </button>
      </form>
    </AuthCard>
  );
}
