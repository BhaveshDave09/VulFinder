"use client";

import { useEffect, useState } from "react";
import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import {
  apiClient,
  ApiClientError,
  type GitHubInstallUrlResponse,
  type GitHubRepositoryResponse,
  type IntegrationResponse,
  type ProjectResponse,
} from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function IntegrationsPage() {
  const { session } = useAuth();
  const activeMembership =
    session?.memberships.find((m) => m.organization_id === session.active_organization_id) ??
    session?.memberships[0];
  const orgId = activeMembership?.organization_id;
  const isAdmin = activeMembership?.role === "owner" || activeMembership?.role === "admin";

  const [integrations, setIntegrations] = useState<IntegrationResponse[]>([]);
  const [projects, setProjects] = useState<ProjectResponse[]>([]);
  const [installMeta, setInstallMeta] = useState<GitHubInstallUrlResponse | null>(null);
  const [selectedIntegrationId, setSelectedIntegrationId] = useState<string | null>(null);
  const [repos, setRepos] = useState<GitHubRepositoryResponse[]>([]);
  const [selectedRepoNames, setSelectedRepoNames] = useState<string[]>([]);
  const [targetProjectId, setTargetProjectId] = useState<string>("");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!orgId) {
      return;
    }
    let cancelled = false;
    apiClient
      .listIntegrations(orgId)
      .then((items) => {
        if (!cancelled) {
          setIntegrations(items);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("Unable to load integrations.");
        }
      });
    apiClient
      .listProjects(orgId)
      .then((items) => {
        if (!cancelled) {
          setProjects(items);
          if (items[0]) {
            setTargetProjectId(items[0].id);
          }
        }
      })
      .catch(() => {
        // Ignore empty/unavailable projects
      });
    return () => {
      cancelled = true;
    };
  }, [orgId]);

  async function handleConnectGitHub() {
    if (!orgId) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      const meta = await apiClient.getGitHubInstallUrl(orgId);
      setInstallMeta(meta);
      if (meta.configured) {
        window.location.href = meta.install_url;
      } else {
        setMessage(
          "GitHub App credentials are not configured on this server yet. Minimal read-only permissions are shown below.",
        );
      }
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Failed to initialize GitHub App.");
    }
  }

  async function handleLoadRepos(integrationId: string) {
    if (!orgId) {
      return;
    }
    setError(null);
    setMessage(null);
    setSelectedIntegrationId(integrationId);
    setSelectedRepoNames([]);
    try {
      const list = await apiClient.listIntegrationRepos(integrationId, orgId);
      setRepos(list);
    } catch (err) {
      setRepos([]);
      setError(err instanceof ApiClientError ? err.message : "Could not load repositories.");
    }
  }

  async function handleImportSelected() {
    if (!orgId || !selectedIntegrationId || !targetProjectId || selectedRepoNames.length === 0) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      await apiClient.selectRepositories(
        selectedIntegrationId,
        { project_id: targetProjectId, repository_full_names: selectedRepoNames },
        orgId,
      );
      setMessage(`Imported ${selectedRepoNames.length} repository target(s).`);
      setSelectedRepoNames([]);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Repository import failed.");
    }
  }

  async function handleRevoke(integrationId: string) {
    if (!orgId) {
      return;
    }
    setError(null);
    try {
      const updated = await apiClient.revokeIntegration(integrationId, orgId);
      setIntegrations((prev) => prev.map((i) => (i.id === integrationId ? updated : i)));
      setMessage("GitHub App installation revoked.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Revocation failed.");
    }
  }

  function toggleRepo(fullName: string) {
    setSelectedRepoNames((prev) =>
      prev.includes(fullName) ? prev.filter((name) => name !== fullName) : [...prev, fullName],
    );
  }

  return (
    <div className="space-y-6">
      {error ? (
        <div
          role="alert"
          className="rounded-[var(--vf-radius-sm)] border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-300"
        >
          {error}
        </div>
      ) : null}
      {message ? (
        <div
          role="status"
          className="rounded-[var(--vf-radius-sm)] border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-sm text-sky-300"
        >
          {message}
        </div>
      ) : null}

      <Card
        title="GitHub App Integration"
        description="Least-privilege read-only access. Installation tokens and private keys never leave the backend."
        badge={
          isAdmin ? (
            <button
              type="button"
              onClick={() => void handleConnectGitHub()}
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-xs font-medium text-slate-950 hover:bg-[var(--vf-accent-hover)]"
            >
              Connect GitHub
            </button>
          ) : (
            <StatusBadge label="Admin required" tone="neutral" />
          )
        }
      >
        <div className="flex flex-wrap gap-2">
          {Object.entries(
            installMeta?.minimal_permissions ?? {
              metadata: "read",
              contents: "read",
              pull_requests: "read",
            },
          ).map(([perm, level]) => (
            <StatusBadge key={perm} label={`${perm}: ${level}`} tone="verified" />
          ))}
        </div>
      </Card>

      <Card
        title="Connected Installations"
        description="Manage installation ownership, repository selection, and revocation."
      >
        {integrations.length === 0 ? (
          <p className="text-sm text-[var(--vf-text-secondary)]">
            No GitHub App installations connected yet.
          </p>
        ) : (
          <ul className="divide-y divide-[var(--vf-border)]">
            {integrations.map((integration) => (
              <li
                key={integration.id}
                className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
              >
                <div>
                  <p className="font-medium text-[var(--vf-text-primary)]">
                    {integration.display_name}
                  </p>
                  <p className="font-mono text-xs text-[var(--vf-text-muted)]">
                    Installation #{integration.external_account_id}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    label={integration.is_enabled ? "active" : integration.status}
                    tone={integration.is_enabled ? "verified" : "critical"}
                  />
                  {integration.is_enabled ? (
                    <button
                      type="button"
                      onClick={() => void handleLoadRepos(integration.id)}
                      className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] px-3 py-1 text-xs text-[var(--vf-text-secondary)] hover:border-[var(--vf-accent)]"
                    >
                      Select repositories
                    </button>
                  ) : null}
                  {isAdmin && integration.is_enabled ? (
                    <button
                      type="button"
                      onClick={() => void handleRevoke(integration.id)}
                      className="rounded-[var(--vf-radius-sm)] border border-rose-500/40 px-3 py-1 text-xs text-rose-300 hover:bg-rose-500/10"
                    >
                      Revoke
                    </button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>

      {selectedIntegrationId ? (
        <Card
          title="Repository Selection"
          description="Select repositories to register as targets inside a project."
        >
          {repos.length === 0 ? (
            <p className="text-sm text-[var(--vf-text-secondary)]">
              No repositories returned (or GitHub credentials not configured).
            </p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center gap-3">
                <select
                  aria-label="Destination project"
                  value={targetProjectId}
                  onChange={(e) => setTargetProjectId(e.target.value)}
                  className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-1.5 text-sm text-[var(--vf-text-primary)]"
                >
                  {projects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  disabled={selectedRepoNames.length === 0 || !targetProjectId}
                  onClick={() => void handleImportSelected()}
                  className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-1.5 text-xs font-medium text-slate-950 disabled:opacity-50"
                >
                  Import selected ({selectedRepoNames.length})
                </button>
              </div>
              <ul className="divide-y divide-[var(--vf-border)]">
                {repos.map((repo) => (
                  <li key={repo.external_id} className="flex items-center justify-between py-2">
                    <label className="flex items-center gap-3 text-sm">
                      <input
                        type="checkbox"
                        checked={selectedRepoNames.includes(repo.full_name)}
                        onChange={() => toggleRepo(repo.full_name)}
                      />
                      <span>{repo.full_name}</span>
                      <span className="font-mono text-xs text-[var(--vf-text-muted)]">
                        {repo.default_branch}
                      </span>
                    </label>
                    <StatusBadge label={repo.private ? "private" : "public"} tone="neutral" />
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      ) : null}
    </div>
  );
}
