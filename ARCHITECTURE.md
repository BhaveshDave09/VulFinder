# VulFinder Architecture

## Overview

VulFinder is structured as a modular monorepo that enforces strict separation of concerns between deterministic analysis, untrusted AI reasoning, human governance, and runtime verification.

```text
┌────────────────┐       HTTP / JSON (/api/v1)       ┌────────────────┐
│   frontend/    │ ────────────────────────────────► │    backend/    │
│ Next.js App    │                                   │    FastAPI     │
└────────────────┘                                   └───────┬────────┘
                                                             │
                       ┌─────────────────────────────────────┼───────────────────┐
                       ▼                                     ▼                   ▼
              ┌─────────────────┐                  ┌─────────────────┐  ┌──────────────────┐
              │   PostgreSQL    │                  │      Redis      │  │     workers/     │
              │ (Source of truth│                  │ (Queue / cache) │◄─│ Background jobs  │
              │  & audit log)   │                  └─────────────────┘  └────────┬─────────┘
              └─────────────────┘                                                │
                                                      ┌──────────────────────────┴────────────┐
                                                      ▼                                       ▼
                                            ┌───────────────────┐                   ┌───────────────────┐
                                            │ security_engine/  │                   │      agents/      │
                                            │ Deterministic     │                   │ AI hypotheses &   │
                                            │ scanners (sandbox)│                   │ triage (untrusted)│
                                            └───────────────────┘                   └───────────────────┘
```

All cross-service status values and contracts live in `shared/`.

## Core Domain Lifecycle & Trust Boundaries

VulFinder explicitly distinguishes five states/provenance classes for security findings so unverified AI output can never masquerade as a confirmed finding or silently auto-merge fixes:

1. **Deterministic Scanner Result (`deterministic_scan`)** — Reproducible output from pinned, sandboxed static/dependency/secret/DAST tools with tool version, rule ID, and location metadata.
2. **AI-Generated Hypothesis (`ai_hypothesis`)** — Untrusted reasoning produced by LLM agents referencing evidence. Always carries provenance and confidence metadata; never treated as confirmed on its own.
3. **Confirmed Vulnerability (`confirmed`)** — Validated via deterministic reproduction, authoritative rule match, or authorized human security review.
4. **Human-Approved Remediation (`human_approved_remediation`)** — A proposed patch/PR explicitly approved by an authorized reviewer prior to merge/deployment.
5. **Verified Remediation (`verified_remediation`)** — Re-scanned after remediation to prove the underlying condition no longer reproduces, with recorded verification evidence.

## Backend Modular Packages (`backend/app/`)

| Package         | Responsibility (planned)                                     |
| --------------- | ------------------------------------------------------------ |
| `api`           | Versioned HTTP routers (`/api/v1`) and health endpoints      |
| `auth`          | Authentication, session/token handling, and RBAC guards      |
| `users`         | User profiles and account lifecycle                          |
| `organizations` | Multi-tenant organization boundaries and memberships         |
| `projects`      | Monitored repositories/applications scoped to an organization|
| `targets`       | Scannable assets (repos, branches, URLs, container images)   |
| `scans`         | Scan jobs, lifecycle transitions, and runner dispatch        |
| `findings`      | Normalized findings with provenance and confirmation state   |
| `remediation`   | Proposed fixes, human approval state, and verification runs  |
| `integrations`  | External SCM (e.g. GitHub App), CI, and issue tracker hooks  |
| `database`      | SQLAlchemy/async DB engine, session factory, and migrations  |
| `common`        | Settings, structured logging, error hierarchy, middleware    |

## Frontend Structure (`frontend/src/`)

- `app/` — Next.js App Router pages, root layout, global styles, loading and error boundaries.
- `components/` — Reusable UI primitives and layout shells.
- `lib/` — Typed API client, environment configuration, and shared helpers.
- `styles/` — Design tokens (`tokens.css`) imported alongside Tailwind CSS v4 theme config.

## Current Phase Scope (Phase 2)

Only scaffolding, tooling, health check, contracts, Docker configuration, and smoke tests are included in Phase 2. Database schemas, migrations, auth enforcement, scanner execution, LLM agent orchestration, and GitHub App integration are deferred to subsequent phases.
