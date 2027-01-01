"use client";

import { useState, type FormEvent } from "react";
import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import { apiClient, ApiClientError } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function ProfilePage() {
  const { session, refresh } = useAuth();
  const [fullName, setFullName] = useState(session?.user.full_name ?? "");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage(null);
    setError(null);
    setSaving(true);
    try {
      await apiClient.updateProfile({ full_name: fullName });
      await refresh();
      setMessage("Profile updated.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to update profile.");
    } finally {
      setSaving(false);
    }
  }

  async function handleResendVerification() {
    setMessage(null);
    setError(null);
    try {
      const res = await apiClient.resendVerification();
      setMessage(res.message);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not resend verification.");
    }
  }

  if (!session) {
    return null;
  }

  return (
    <div className="space-y-6">
      <Card
        title="User Profile"
        description="Manage your account details and email verification status."
        badge={
          <StatusBadge
            label={session.user.email_verified ? "Verified" : "Unverified"}
            tone={session.user.email_verified ? "verified" : "hypothesis"}
          />
        }
      >
        <form onSubmit={handleSave} className="max-w-md space-y-4">
          {error ? (
            <p role="alert" className="text-sm text-rose-300">
              {error}
            </p>
          ) : null}
          {message ? (
            <p role="status" className="text-sm text-emerald-300">
              {message}
            </p>
          ) : null}

          <label className="block space-y-1.5 text-sm">
            <span className="text-[var(--vf-text-secondary)]">Email</span>
            <input
              type="email"
              disabled
              value={session.user.email}
              className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-bg)] px-3 py-2 text-[var(--vf-text-muted)]"
            />
          </label>

          <label className="block space-y-1.5 text-sm">
            <span className="text-[var(--vf-text-secondary)]">Full name</span>
            <input
              type="text"
              required
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
            />
          </label>

          <div className="flex flex-wrap gap-3">
            <button
              type="submit"
              disabled={saving}
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)] disabled:opacity-60"
            >
              {saving ? "Saving..." : "Save changes"}
            </button>
            {!session.user.email_verified ? (
              <button
                type="button"
                onClick={() => void handleResendVerification()}
                className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] px-4 py-2 text-sm text-[var(--vf-text-secondary)] hover:border-[var(--vf-accent)] hover:text-[var(--vf-text-primary)]"
              >
                Resend verification email
              </button>
            ) : null}
          </div>
        </form>
      </Card>
    </div>
  );
}
