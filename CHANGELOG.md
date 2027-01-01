# Changelog

All notable changes to **VulFinder** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2027-01-01 (Phase 2 — Project Scaffolding)

### Added

- Monorepo directory layout: `frontend/`, `backend/`, `agents/`, `security_engine/`, `workers/`, `shared/`, `infrastructure/`, `tests/`, `docs/`.
- Root documentation: `README.md`, `ARCHITECTURE.md`, `SECURITY.md`, `DEVELOPMENT.md`, `CHANGELOG.md`.
- Next.js App Router frontend scaffold with TypeScript, Tailwind CSS v4, design tokens, reusable UI components, typed API client, environment config, and error/loading boundaries.
- FastAPI backend scaffold with modular packages (`api`, `auth`, `users`, `organizations`, `projects`, `targets`, `scans`, `findings`, `remediation`, `integrations`, `database`, `common`), Pydantic v2 settings, structured JSON logging, centralized error handling, `/api/v1` versioning, and health endpoint.
- Shared domain contracts defining strict finding provenance and lifecycle states (`deterministic_scan`, `ai_hypothesis`, `confirmed`, `human_approved_remediation`, `verified_remediation`).
- Placeholder packages for `agents/`, `security_engine/`, and `workers/` (including Redis worker heartbeat entrypoint).
- Dockerfiles for backend, frontend, and worker services plus `docker-compose.yml` with PostgreSQL, Redis, backend, frontend, worker, health checks, and persistent database volume.
- Developer quality configs: ESLint, Prettier, Ruff, mypy, pytest, `.gitignore`, and `.env.example` templates.
