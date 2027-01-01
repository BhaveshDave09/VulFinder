# Security Policy & Design Principles

## Reporting a Vulnerability

If you discover a security vulnerability in VulFinder itself, please do **not** open a public issue. Report it privately to the repository maintainers with reproduction steps and impact details.

## Phase 2 Security Baseline

This scaffold intentionally contains **no production credentials, no live external integrations, and no active scanning or code-execution endpoints**.

### Enforced Repository Controls

- `.env` and secret key patterns are excluded via `.gitignore`.
- Only `.env.example` placeholder templates are committed.
- Backend settings load from environment variables via Pydantic with explicit defaults limited to local development.
- Centralized FastAPI error handling suppresses internal stack traces in JSON error responses.
- Dockerfiles run application processes as non-root users where applicable and expose only required service ports.

### Planned Security Requirements (Subsequent Phases)

1. **Multi-tenant authorization**: Every project, target, scan, finding, and remediation query must enforce organization-scoped authorization on the server side.
2. **Untrusted input & prompt injection defense**: Repository contents, scanner logs, web responses, and commit messages fed to AI agents must be treated as untrusted data. Agents must have no direct merge, shell, or arbitrary network egress privileges.
3. **SSRF & sandbox isolation**: Active scanners and target fetches must run in egress-restricted, ephemeral sandboxes blocking loopback, link-local (`169.254.169.254`), and private RFC1918 ranges unless explicitly allowlisted.
4. **Least-privilege GitHub App permissions**: Request only repository-scoped permissions required for reading code and opening draft remediation PRs; never grant org-wide admin permissions.
5. **Human-in-the-loop remediation**: AI-generated patches must never auto-merge without explicit human approval and subsequent deterministic re-verification.
6. **Auditability**: Record immutable audit events for state transitions between `deterministic_scan`, `ai_hypothesis`, `confirmed`, `human_approved_remediation`, and `verified_remediation`.
