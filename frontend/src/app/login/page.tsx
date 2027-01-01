"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { AuthCard } from "@/components/auth/auth-card";
import { apiClient, ApiClientError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function LoginPage() {
  const router = useRouter();
  const { setSession } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const session = await apiClient.login({ email, password });
      setSession(session);
      router.push(session.memberships.length === 0 ? "/onboarding" : "/dashboard");
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Unable to sign in. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthCard
      title="Sign in to VulFinder"
      subtitle="Authenticate with your workspace credentials."
      footer={
        <div className="flex items-center justify-between gap-2">
          <Link href="/forgot-password" className="text-[var(--vf-accent)] hover:underline">
            Forgot password?
          </Link>
          <Link href="/register" className="text-[var(--vf-accent)] hover:underline">
            Create account
          </Link>
        </div>
      }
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
          <span className="text-[var(--vf-text-secondary)]">Email</span>
          <input
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
          />
        </label>

        <label className="block space-y-1.5 text-sm">
          <span className="text-[var(--vf-text-secondary)]">Password</span>
          <input
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
          />
        </label>

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)] disabled:opacity-60"
        >
          {submitting ? "Signing in..." : "Sign in"}
        </button>
      </form>
    </AuthCard>
  );
}
