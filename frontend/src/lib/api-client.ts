import { env } from "./env";

export type OrganizationRole = "owner" | "admin" | "developer" | "viewer";

export interface ApiErrorPayload {
  error: {
    code: string;
    message: string;
    request_id?: string | null;
  };
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;

  constructor(status: number, code: string, message: string, requestId: string | null = null) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
  timestamp: string;
}

export interface UserPublic {
  id: string;
  email: string;
  full_name: string;
  email_verified: boolean;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface MembershipSummary {
  membership_id: string;
  organization_id: string;
  organization_name: string;
  organization_slug: string;
  role: OrganizationRole;
}

export interface AuthSessionResponse {
  user: UserPublic;
  active_organization_id: string | null;
  memberships: MembershipSummary[];
  csrf_token: string;
  session_expires_at: string;
}

export interface OrganizationResponse {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  settings_json: Record<string, unknown>;
  role: OrganizationRole;
  created_at: string;
  updated_at: string;
}

export interface MemberResponse {
  membership_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: OrganizationRole;
  created_at: string;
}

export interface ProjectResponse {
  id: string;
  organization_id: string;
  name: string;
  slug: string;
  description: string | null;
  is_archived: boolean;
  created_at: string;
  updated_at: string;
}

export interface AuditLogResponse {
  id: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  actor_user_id: string | null;
  metadata_json: Record<string, unknown>;
  created_at: string;
}

export interface MessageResponse {
  message: string;
  dev_token?: string | null;
}

export type TargetVerificationMethod = "dns_txt" | "http_file";
export type ScanPolicy = "passive_only" | "standard_dast" | "authenticated_dast";

export interface GitHubInstallUrlResponse {
  install_url: string;
  state: string;
  configured: boolean;
  minimal_permissions: Record<string, string>;
}

export interface IntegrationResponse {
  id: string;
  organization_id: string;
  provider: string;
  external_account_id: string;
  display_name: string;
  is_enabled: boolean;
  status: string;
  permissions: Record<string, string>;
  webhook_registered: boolean;
  config_summary: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface GitHubRepositoryResponse {
  external_id: string;
  full_name: string;
  name: string;
  owner_login: string;
  html_url: string;
  private: boolean;
  default_branch: string;
  latest_commit_sha: string | null;
  latest_commit_message: string | null;
  branches: string[];
}

export interface TargetResponse {
  id: string;
  organization_id: string;
  project_id: string;
  name: string;
  target_type: string;
  uri: string;
  default_branch: string | null;
  verification_status: string | null;
  verification_method: string | null;
  verification_instructions: Record<string, string> | null;
  allowed_hosts: string[];
  allowed_paths: string[];
  scan_policy: string | null;
  authorized_until: string | null;
  metadata_summary: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface VerifyTargetResponse {
  target_id: string;
  verified: boolean;
  verification_status: string;
  detail: string;
  resolved_ips: string[];
}

const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
let cachedCsrfToken: string | null = null;

function readCsrfCookie(): string | null {
  if (typeof document === "undefined") {
    return cachedCsrfToken;
  }
  const match = document.cookie
    .split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith("vulfinder_csrf="));
  if (match) {
    return decodeURIComponent(match.slice("vulfinder_csrf=".length));
  }
  return cachedCsrfToken;
}

export function setCachedCsrfToken(token: string | null): void {
  cachedCsrfToken = token;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);

  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (UNSAFE_METHODS.has(method)) {
    const csrfToken = readCsrfCookie();
    if (csrfToken && !headers.has("X-CSRF-Token")) {
      headers.set("X-CSRF-Token", csrfToken);
    }
  }

  const response = await fetch(`${env.apiBaseUrl}${normalizedPath}`, {
    ...init,
    method,
    headers,
    credentials: "include",
    cache: "no-store",
  });

  if (!response.ok) {
    let payload: ApiErrorPayload | null = null;
    try {
      payload = (await response.json()) as ApiErrorPayload;
    } catch {
      // Ignore non-JSON error bodies
    }
    throw new ApiClientError(
      response.status,
      payload?.error?.code ?? "HTTP_ERROR",
      payload?.error?.message ?? `Request failed with status ${response.status}`,
      payload?.error?.request_id ?? null,
    );
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const apiClient = {
  getHealth: () => request<HealthResponse>("/health"),

  // Auth
  register: async (payload: { email: string; full_name: string; password: string }) => {
    const res = await request<AuthSessionResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setCachedCsrfToken(res.csrf_token);
    return res;
  },
  login: async (payload: { email: string; password: string }) => {
    const res = await request<AuthSessionResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    setCachedCsrfToken(res.csrf_token);
    return res;
  },
  logout: async () => {
    const res = await request<MessageResponse>("/auth/logout", { method: "POST" });
    setCachedCsrfToken(null);
    return res;
  },
  getMe: async () => {
    const res = await request<AuthSessionResponse>("/auth/me");
    setCachedCsrfToken(res.csrf_token);
    return res;
  },
  updateProfile: (payload: { full_name: string }) =>
    request<UserPublic>("/auth/me", { method: "PATCH", body: JSON.stringify(payload) }),
  verifyEmail: (token: string) =>
    request<MessageResponse>("/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  resendVerification: () =>
    request<MessageResponse>("/auth/resend-verification", { method: "POST" }),
  forgotPassword: (email: string) =>
    request<MessageResponse>("/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  resetPassword: (payload: { token: string; new_password: string }) =>
    request<MessageResponse>("/auth/reset-password", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Organizations
  listOrganizations: () => request<OrganizationResponse[]>("/organizations"),
  createOrganization: (payload: { name: string; description?: string }) =>
    request<OrganizationResponse>("/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getOrganization: (orgId: string) => request<OrganizationResponse>(`/organizations/${orgId}`),
  updateOrganization: (orgId: string, payload: { name?: string; description?: string }) =>
    request<OrganizationResponse>(`/organizations/${orgId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  switchOrganization: (orgId: string) =>
    request<OrganizationResponse>(`/organizations/${orgId}/switch`, { method: "POST" }),
  listMembers: (orgId: string) => request<MemberResponse[]>(`/organizations/${orgId}/members`),
  addMember: (orgId: string, payload: { email: string; role: OrganizationRole }) =>
    request<MemberResponse>(`/organizations/${orgId}/members`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateMemberRole: (orgId: string, membershipId: string, role: OrganizationRole) =>
    request<MemberResponse>(`/organizations/${orgId}/members/${membershipId}`, {
      method: "PATCH",
      body: JSON.stringify({ role }),
    }),
  removeMember: (orgId: string, membershipId: string) =>
    request<void>(`/organizations/${orgId}/members/${membershipId}`, { method: "DELETE" }),
  listAuditLogs: (orgId: string) =>
    request<AuditLogResponse[]>(`/organizations/${orgId}/audit-logs`),

  // Projects
  listProjects: (orgId?: string) =>
    request<ProjectResponse[]>("/projects", {
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  createProject: (payload: { name: string; description?: string }, orgId?: string) =>
    request<ProjectResponse>("/projects", {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
      body: JSON.stringify(payload),
    }),

  // Integrations (GitHub App)
  listIntegrations: (orgId?: string) =>
    request<IntegrationResponse[]>("/integrations", {
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  getGitHubInstallUrl: (orgId?: string) =>
    request<GitHubInstallUrlResponse>("/integrations/github/install-url", {
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  listIntegrationRepos: (integrationId: string, orgId?: string) =>
    request<GitHubRepositoryResponse[]>(`/integrations/${integrationId}/repositories`, {
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  selectRepositories: (
    integrationId: string,
    payload: { project_id: string; repository_full_names: string[] },
    orgId?: string,
  ) =>
    request<unknown>(`/integrations/${integrationId}/repositories/select`, {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
      body: JSON.stringify(payload),
    }),
  registerWebhook: (integrationId: string, orgId?: string) =>
    request<unknown>(`/integrations/${integrationId}/webhooks/register`, {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  revokeIntegration: (integrationId: string, orgId?: string) =>
    request<IntegrationResponse>(`/integrations/${integrationId}/revoke`, {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),

  // Targets (Live websites & selected repos)
  listTargets: (orgId?: string) =>
    request<TargetResponse[]>("/targets", {
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  registerWebsiteTarget: (
    payload: {
      project_id: string;
      name: string;
      url: string;
      verification_method: TargetVerificationMethod;
      allowed_hosts: string[];
      allowed_paths: string[];
      scan_policy: ScanPolicy;
      authorized_days?: number;
    },
    orgId?: string,
  ) =>
    request<TargetResponse>("/targets/website", {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
      body: JSON.stringify(payload),
    }),
  verifyTarget: (targetId: string, orgId?: string) =>
    request<VerifyTargetResponse>(`/targets/${targetId}/verify`, {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  revokeTarget: (targetId: string, orgId?: string) =>
    request<TargetResponse>(`/targets/${targetId}/revoke`, {
      method: "POST",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
  deleteTarget: (targetId: string, orgId?: string) =>
    request<void>(`/targets/${targetId}`, {
      method: "DELETE",
      headers: orgId ? { "X-Organization-Id": orgId } : undefined,
    }),
};
