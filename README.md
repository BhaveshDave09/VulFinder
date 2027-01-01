# VulFinder

VulFinder is an AI-assisted application security platform organized as a clean monorepo. It separates deterministic security scanning, AI-assisted triage/hypothesis generation, vulnerability confirmation, human-approved remediation, and remediation verification into explicit architectural boundaries.

> **Status:** Phase 2 — Project Scaffolding complete. Product features (database models, auth flows, scanners, agents, remediation PRs) are intentionally **not** implemented yet.

## Repository Structure

```text
VulFinder/
├── frontend/          # Next.js (App Router, TypeScript, Tailwind CSS)
├── backend/           # FastAPI API service (modular domain packages)
├── agents/            # AI agent interfaces & orchestration stubs (hypothesis-only boundary)
├── security_engine/   # Deterministic scanner adapter interfaces & normalization stubs
├── workers/           # Background worker service entrypoint (Redis-backed queue target)
├── shared/            # Shared contracts, provenance/lifecycle enums, and schemas
├── infrastructure/    # Dockerfiles and deployment infrastructure assets
├── tests/             # Cross-service smoke, contract, and config validation tests
├── docs/              # Supplementary technical documentation
├── docker-compose.yml # Local multi-service stack (PostgreSQL, Redis, backend, frontend, worker)
├── pyproject.toml     # Shared Python linting (Ruff), typing (mypy), and test (pytest) config
└── .env.example       # Environment variable template (never commit .env)
```

## Quick Start

See [DEVELOPMENT.md](./DEVELOPMENT.md) for local setup without Docker and with Docker Compose.

### Local (without Docker)

```bash
# Backend + shared Python tooling
python -m venv .venv
.venv\Scripts\activate      # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r backend/requirements-dev.txt
uvicorn backend.app.main:app --reload --port 8000

# Frontend
cd frontend
npm install
npm run dev
```

### With Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

## Core Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md) — Monorepo architecture, service boundaries, and finding lifecycle model.
- [SECURITY.md](./SECURITY.md) — Trust boundaries, secret handling, sandboxing principles, and vulnerability reporting.
- [DEVELOPMENT.md](./DEVELOPMENT.md) — Tooling, conventions, environment variables, and verification commands.
- [CHANGELOG.md](./CHANGELOG.md) — Version and phase history.
