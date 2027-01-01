"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { AuthCard } from "@/components/auth/auth-card";
import { apiClient, ApiClientError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function RegisterPage() {
  const router = useRouter();
  const { setSession } = useAuth();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const session = await apiClient.register({
        full_name: fullName,
        email,
        password,
      });
      setSession(session);
      router.push("/onboarding");
    } catch (err) {
      setError(
        err instanceof ApiClientError ? err.message : "Registration failed. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AuthCard
      title="Create your VulFinder account"
      subtitle="Passwords are hashed with Argon2id and require at least 10 characters."
      footer={
        <p>
          Already have an account?{" "}
          <Link href="/login" className="text-[var(--vf-accent)] hover:underline">
            Sign in
          </Link>
        </p>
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
          <span className="text-[var(--vf-text-secondary)]">Full name</span>
          <input
            type="text"
            required
            autoComplete="name"
            value={fullName}
            onChange={(e) => setFullName(e.target.value)}
            className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
          />
        </label>

        <label className="block space-y-1.5 text-sm">
          <span className="text-[var(--vf-text-secondary)]">Work email</span>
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
            minLength={10}
            autoComplete="new-password"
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
          {submitting ? "Creating account..." : "Create account"}
        </button>
      </form>
    </AuthCard>
  );
}
