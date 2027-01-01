"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";
import { StatusBadge } from "@/components/ui/status-badge";
import { apiClient } from "@/lib/api-client";
import { useAuth } from "@/lib/auth-context";

const NAV_ITEMS = [
  { href: "/dashboard", label: "Overview" },
  { href: "/dashboard/targets", label: "Targets" },
  { href: "/dashboard/integrations", label: "Integrations" },
  { href: "/dashboard/profile", label: "Profile" },
  { href: "/dashboard/settings/organization", label: "Organization Settings" },
];

export default function DashboardLayout({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const { session, loading, refresh, logout } = useAuth();

  useEffect(() => {
    if (loading) {
      return;
    }
    if (!session) {
      router.replace("/login");
    } else if (session.memberships.length === 0) {
      router.replace("/onboarding");
    }
  }, [loading, session, router]);

  if (loading || !session || session.memberships.length === 0) {
    return (
      <div className="py-12 text-center text-sm text-[var(--vf-text-secondary)]">
        Checking authenticated session...
      </div>
    );
  }

  const activeMembership =
    session.memberships.find((m) => m.organization_id === session.active_organization_id) ??
    session.memberships[0];

  async function handleOrgSwitch(orgId: string) {
    await apiClient.switchOrganization(orgId);
    await refresh();
  }

  async function handleLogout() {
    await logout();
    router.replace("/login");
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-[var(--vf-radius-lg)] border border-[var(--vf-border)] bg-[var(--vf-surface)] px-5 py-3">
        <nav className="flex flex-wrap items-center gap-2" aria-label="Dashboard navigation">
          {NAV_ITEMS.map((item) => {
            const active = pathname === item.href;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`rounded-[var(--vf-radius-sm)] px-3 py-1.5 text-sm transition ${
                  active
                    ? "bg-[var(--vf-surface-elevated)] font-medium text-[var(--vf-text-primary)]"
                    : "text-[var(--vf-text-secondary)] hover:text-[var(--vf-text-primary)]"
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        <div className="flex flex-wrap items-center gap-3">
          {activeMembership ? (
            <>
              <select
                aria-label="Active organization"
                value={activeMembership.organization_id}
                onChange={(e) => void handleOrgSwitch(e.target.value)}
                className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] px-2.5 py-1.5 text-xs text-[var(--vf-text-primary)]"
              >
                {session.memberships.map((m) => (
                  <option key={m.organization_id} value={m.organization_id}>
                    {m.organization_name}
                  </option>
                ))}
              </select>
              <StatusBadge label={activeMembership.role} tone="accent" />
            </>
          ) : null}
          <button
            type="button"
            onClick={() => void handleLogout()}
            className="rounded-[var(--vf-radius-sm)] border border-[var(--vf-border)] px-3 py-1.5 text-xs text-[var(--vf-text-secondary)] transition hover:border-rose-500/40 hover:text-rose-300"
          >
            Sign out
          </button>
        </div>
      </div>

      {children}
    </div>
  );
}
