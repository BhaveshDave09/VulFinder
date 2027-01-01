"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import { apiClient, ApiClientError, type ProjectResponse } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function DashboardPage() {
  const { session } = useAuth();
  const activeMembership =
    session?.memberships.find((m) => m.organization_id === session.active_organization_id) ??
    session?.memberships[0];

  const [projects, setProjects] = useState<ProjectResponse[]>([]);
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const canCreateProject =
    activeMembership?.role === "owner" ||
    activeMembership?.role === "admin" ||
    activeMembership?.role === "developer";

  useEffect(() => {
    if (!activeMembership) {
      return;
    }
    let cancelled = false;
    apiClient
      .listProjects(activeMembership.organization_id)
      .then((items) => {
        if (!cancelled) {
          setProjects(items);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof ApiClientError ? err.message : "Failed to load projects.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [activeMembership]);

  async function handleCreateProject(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!activeMembership) {
      return;
    }
    setError(null);
    setSubmitting(true);
    try {
      const created = await apiClient.createProject({ name }, activeMembership.organization_id);
      setProjects((prev) => [created, ...prev]);
      setName("");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to create project.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">
            {activeMembership?.organization_name ?? "Workspace"}
          </h1>
          <p className="text-sm text-[var(--vf-text-secondary)]">
            Signed in as {session?.user.email}
          </p>
        </div>
        <StatusBadge
          label={session?.user.email_verified ? "Email verified" : "Email unverified"}
          tone={session?.user.email_verified ? "verified" : "hypothesis"}
        />
      </div>

      <Card
        title="Tenant-Isolated Projects"
        description="Scoped server-side to your active organization via membership verification and RLS context."
      >
        {error ? (
          <p role="alert" className="mb-3 text-sm text-rose-300">
            {error}
          </p>
        ) : null}

        {canCreateProject ? (
          <form onSubmit={handleCreateProject} className="mb-4 flex gap-2">
            <input
              type="text"
              required
              minLength={2}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="New project name"
              className="flex-1 rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)] outline-none focus:border-[var(--vf-accent)]"
            />
            <button
              type="submit"
              disabled={submitting}
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)] disabled:opacity-60"
            >
              {submitting ? "Adding..." : "Create"}
            </button>
          </form>
        ) : (
          <p className="mb-4 text-xs text-[var(--vf-text-muted)]">
            Viewer role has read-only access to organization projects.
          </p>
        )}

        {projects.length === 0 ? (
          <p className="text-sm text-[var(--vf-text-secondary)]">No projects created yet.</p>
        ) : (
          <ul className="divide-y divide-[var(--vf-border)]">
            {projects.map((project) => (
              <li key={project.id} className="flex items-center justify-between py-2.5 text-sm">
                <div>
                  <p className="font-medium text-[var(--vf-text-primary)]">{project.name}</p>
                  <p className="font-mono text-xs text-[var(--vf-text-muted)]">{project.slug}</p>
                </div>
                <span className="font-mono text-xs text-[var(--vf-text-muted)]">
                  {project.id.slice(0, 8)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
