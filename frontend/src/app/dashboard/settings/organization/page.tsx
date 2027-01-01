"use client";

import { useEffect, useState, type FormEvent } from "react";
import { Card } from "@/components/ui/card";
import { StatusBadge } from "@/components/ui/status-badge";
import {
  apiClient,
  ApiClientError,
  type AuditLogResponse,
  type MemberResponse,
  type OrganizationRole,
} from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

const ROLES: OrganizationRole[] = ["owner", "admin", "developer", "viewer"];

export default function OrganizationSettingsPage() {
  const { session, refresh } = useAuth();
  const activeMembership =
    session?.memberships.find((m) => m.organization_id === session.active_organization_id) ??
    session?.memberships[0];
  const orgId = activeMembership?.organization_id;
  const isAdmin = activeMembership?.role === "owner" || activeMembership?.role === "admin";

  const [orgName, setOrgName] = useState(activeMembership?.organization_name ?? "");
  const [members, setMembers] = useState<MemberResponse[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogResponse[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<OrganizationRole>("developer");
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!orgId) {
      return;
    }
    let cancelled = false;
    apiClient
      .getOrganization(orgId)
      .then((org) => {
        if (!cancelled) {
          setOrgName(org.name);
        }
      })
      .catch(() => {
        // Keep existing membership name if metadata fetch fails
      });
    apiClient
      .listMembers(orgId)
      .then((items) => {
        if (!cancelled) {
          setMembers(items);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("Unable to load members.");
        }
      });
    if (isAdmin) {
      apiClient
        .listAuditLogs(orgId)
        .then((items) => {
          if (!cancelled) {
            setAuditLogs(items);
          }
        })
        .catch(() => {
          if (!cancelled) {
            setAuditLogs([]);
          }
        });
    }
    return () => {
      cancelled = true;
    };
  }, [orgId, isAdmin]);

  async function handleSaveOrg(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      await apiClient.updateOrganization(orgId, { name: orgName });
      await refresh();
      setMessage("Organization updated.");
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Update failed.");
    }
  }

  async function handleAddMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setError(null);
    setMessage(null);
    try {
      const added = await apiClient.addMember(orgId, { email: inviteEmail, role: inviteRole });
      setMembers((prev) => [...prev, added]);
      setInviteEmail("");
      setMessage(`Added ${added.email} as ${added.role}.`);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Could not add member.");
    }
  }

  async function handleRoleChange(membershipId: string, role: OrganizationRole) {
    if (!orgId) {
      return;
    }
    setError(null);
    try {
      const updated = await apiClient.updateMemberRole(orgId, membershipId, role);
      setMembers((prev) => prev.map((m) => (m.membership_id === membershipId ? updated : m)));
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : "Role update failed.");
    }
  }

  if (!activeMembership) {
    return null;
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

      <Card
        title="Organization Details"
        description="Manage workspace metadata and tenant identity."
        badge={<StatusBadge label={activeMembership.role} tone="accent" />}
      >
        <form onSubmit={handleSaveOrg} className="max-w-md space-y-3">
          <label className="block space-y-1.5 text-sm">
            <span className="text-[var(--vf-text-secondary)]">Organization name</span>
            <input
              type="text"
              required
              disabled={!isAdmin}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
              className="w-full rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-[var(--vf-text-primary)] disabled:opacity-60"
            />
          </label>
          {isAdmin ? (
            <button
              type="submit"
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)]"
            >
              Save organization
            </button>
          ) : (
            <p className="text-xs text-[var(--vf-text-muted)]">
              Only Owners and Admins can modify organization settings.
            </p>
          )}
        </form>
      </Card>

      <Card title="Members & Roles" description="Enforce least-privilege RBAC across your team.">
        {isAdmin ? (
          <form onSubmit={handleAddMember} className="mb-4 flex flex-wrap gap-2">
            <input
              type="email"
              required
              placeholder="teammate@example.com"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              className="min-w-56 flex-1 rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            />
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as OrganizationRole)}
              className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-3 py-2 text-sm text-[var(--vf-text-primary)]"
            >
              {ROLES.filter((r) => r !== "owner" || activeMembership.role === "owner").map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              className="rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 hover:bg-[var(--vf-accent-hover)]"
            >
              Add member
            </button>
          </form>
        ) : null}

        <ul className="divide-y divide-[var(--vf-border)]">
          {members.map((member) => (
            <li
              key={member.membership_id}
              className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-sm"
            >
              <div>
                <p className="font-medium text-[var(--vf-text-primary)]">{member.full_name}</p>
                <p className="text-xs text-[var(--vf-text-muted)]">{member.email}</p>
              </div>
              {isAdmin && (member.role !== "owner" || activeMembership.role === "owner") ? (
                <select
                  aria-label={`Role for ${member.email}`}
                  value={member.role}
                  onChange={(e) =>
                    void handleRoleChange(member.membership_id, e.target.value as OrganizationRole)
                  }
                  className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-2.5 py-1 text-xs text-[var(--vf-text-primary)]"
                >
                  {ROLES.filter((r) => r !== "owner" || activeMembership.role === "owner").map(
                    (r) => (
                      <option key={r} value={r}>
                        {r}
                      </option>
                    ),
                  )}
                </select>
              ) : (
                <StatusBadge label={member.role} tone="neutral" />
              )}
            </li>
          ))}
        </ul>
      </Card>

      {isAdmin ? (
        <Card
          title="Recent Audit Events"
          description="Immutable security and governance events scoped to this organization."
        >
          {auditLogs.length === 0 ? (
            <p className="text-sm text-[var(--vf-text-secondary)]">No events recorded yet.</p>
          ) : (
            <ul className="divide-y divide-[var(--vf-border)] font-mono text-xs">
              {auditLogs.slice(0, 15).map((entry) => (
                <li key={entry.id} className="flex flex-wrap items-center justify-between py-2">
                  <span className="text-[var(--vf-accent)]">{entry.action}</span>
                  <span className="text-[var(--vf-text-muted)]">
                    {new Date(entry.created_at).toLocaleString()}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      ) : null}
    </div>
  );
}
