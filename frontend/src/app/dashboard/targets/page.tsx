"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import {
  apiClient,
  ApiClientError,
  type ProjectResponse,
  type ScanPolicy,
  type TargetResponse,
  type TargetVerificationMethod,
} from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

export default function TargetsPage() {
  const { session } = useAuth();
  const activeMembership =
    session?.memberships.find((m) => m.organization_id === session.active_organization_id) ??
    session?.memberships[0];
  const orgId = activeMembership?.organization_id;
  const canEdit =
    activeMembership?.role === "owner" ||
    activeMembership?.role === "admin" ||
    activeMembership?.role === "developer";
  const isAdmin = activeMembership?.role === "owner" || activeMembership?.role === "admin";

  const [projects, setProjects] = useState<ProjectResponse[]>([]);
  const [targets, setTargets] = useState<TargetResponse[]>([]);
  const [projectId, setProjectId] = useState("");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [method, setMethod] = useState<TargetVerificationMethod>("dns_txt");
  const [allowedPaths, setAllowedPaths] = useState("/");
  const [scanPolicy, setScanPolicy] = useState<ScanPolicy>("passive_only");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!orgId) {
      return;
    }
    let cancelled = false;
    apiClient
      .listProjects(orgId)
      .then((items) => {
        if (!cancelled) {
          setProjects(items);
          if (items[0]) {
            setProjectId(items[0].id);
          }
        }
      })
      .catch(() => {
        // Ignore
      });
    apiClient
      .listTargets(orgId)
      .then((items) => {
        if (!cancelled) {
          setTargets(items);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("Unable to load targets.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [orgId]);

  async function handleAddWebsite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!orgId || !projectId) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      const created = await apiClient.registerWebsiteTarget(
        {
          project_id: projectId,
          name,
          url,
          verification_method: method,
          allowed_hosts: [],
          allowed_paths: allowedPaths
            .split(",")
            .map((p) => p.trim())
            .filter(Boolean),
          scan_policy: scanPolicy,
        },
        orgId,
      );
      setTargets((prev) => [created, ...prev]);
      setName("");
      setUrl("");
      setMessage("Website registered. Complete ownership verification before scanning.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not register website target.");
    }
  }

  async function handleVerify(targetId: string) {
    if (!orgId) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      const res = await apiClient.verifyTarget(targetId, orgId);
      setMessage(res.detail);
      const refreshed = await apiClient.listTargets(orgId);
      setTargets(refreshed);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Verification check failed.");
    }
  }

  async function handleRevoke(targetId: string) {
    if (!orgId) {
      return;
    }
    setError(null);
    try {
      const updated = await apiClient.revokeTarget(targetId, orgId);
      setTargets((prev) => prev.map((t) => (t.id === targetId ? updated : t)));
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Revocation failed.");
    }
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
          className="rounded-[var(--vf-radius-sm)] border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-sm text-emerald-300"
        >
          {message}
        </div>
      ) : null}

      {canEdit ? (
        <Card
          title="Add Live Website Target"
          description="Destinations are checked against SSRF/egress policies blocking loopback, private IPs, link-local, and cloud metadata."
        >
          <form onSubmit={handleAddWebsite} className="grid gap-3 md:grid-cols-2">
            <select
              required
              aria-label="Project"
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            >
              {projects.length === 0 ? (
                <option value="">Create a project first</option>
              ) : (
                projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))
              )}
            </select>
            <input
              type="text"
              required
              placeholder="Target name (e.g. Production Web)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            />
            <input
              type="url"
              required
              placeholder="https://app.example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            />
            <input
              type="text"
              placeholder="Allowed paths (e.g. /api, /app)"
              value={allowedPaths}
              onChange={(e) => setAllowedPaths(e.target.value)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            />
            <select
              aria-label="Verification method"
              value={method}
              onChange={(e) => setMethod(e.target.value as TargetVerificationMethod)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            >
              <option value="dns_txt">DNS TXT verification</option>
              <option value="http_file">HTTP verification file</option>
            </select>
            <select
              aria-label="Scan policy"
              value={scanPolicy}
              onChange={(e) => setScanPolicy(e.target.value as ScanPolicy)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            >
              <option value="passive_only">Passive only</option>
              <option value="standard_dast">Standard DAST</option>
              <option value="authenticated_dast">Authenticated DAST</option>
            </select>
            <div className="md:col-span-2">
              <button
                type="submit"
                disabled={!projectId}
                className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 hover:bg-[var(--vf-accent-hover)] disabled:opacity-50"
              >
                Register website
              </button>
            </div>
          </form>
        </Card>
      ) : null}

      <Card
        title="Registered Targets"
        description="GitHub repositories and verified live websites inside your active organization."
      >
        {targets.length === 0 ? (
          <p className="text-sm text-[var(--vf-text-secondary)]">No targets registered yet.</p>
        ) : (
          <ul className="divide-y divide-[var(--vf-border)]">
            {targets.map((target) => {
              const isWeb = target.target_type === "web_app" || target.target_type === "api";
              const statusTone =
                target.verification_status === "verified"
                  ? "verified"
                  : target.verification_status === "revoked"
                    ? "critical"
                    : "hypothesis";
              return (
                <li key={target.id} className="space-y-2 py-4 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-medium text-[var(--vf-text-primary)]">{target.name}</p>
                      <p className="font-mono text-xs text-[var(--vf-text-muted)]">{target.uri}</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge label={target.target_type} tone="accent" />
                      {isWeb ? (
                        <StatusBadge
                          label={target.verification_status ?? "pending"}
                          tone={statusTone}
                        />
                      ) : (
                        <StatusBadge label={target.default_branch ?? "main"} tone="neutral" />
                      )}
                      {isWeb && canEdit && target.verification_status === "pending" ? (
                        <button
                          type="button"
                          onClick={() => void handleVerify(target.id)}
                          className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] px-2.5 py-1 text-xs text-[var(--vf-accent)] hover:border-[var(--vf-accent)]"
                        >
                          Verify ownership
                        </button>
                      ) : null}
                      {isWeb && isAdmin && target.verification_status !== "revoked" ? (
                        <button
                          type="button"
                          onClick={() => void handleRevoke(target.id)}
                          className="rounded-[var(--vf-radius-sm)] border border-rose-500/40 px-2.5 py-1 text-xs text-rose-300"
                        >
                          Revoke
                        </button>
                      ) : null}
                    </div>
                  </div>
                  {isWeb && target.verification_instructions ? (
                    <div className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] p-3 font-mono text-xs text-[var(--vf-text-secondary)]">
                      {Object.entries(target.verification_instructions).map(([k, v]) => (
                        <p key={k}>
                          <span className="text-[var(--vf-text-muted)]">{k}:</span> {v}
                        </p>
                      ))}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </div>
  );
}
