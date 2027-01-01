# Development Guide

## Prerequisites

- **Node.js** 20+ (verified on v24.11.1) and **npm** 10+
- **Python** 3.12+ (verified on 3.13.7)
- **Docker** & **Docker Compose v2** (optional for local host dev; required for full multi-service container stack)
- **Git**

## Environment Setup

Copy the environment templates before running services locally:

```bash
cp .env.example .env
cp frontend/.env.example frontend/.env.local
cp backend/.env.example backend/.env
```

Never commit real `.env` files, API tokens, private keys, or database passwords.

## Local Python Setup (Backend, Shared, Agents, Engine, Workers)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements-dev.txt
```

Run the backend API locally:

```powershell
uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
```

Health check endpoint: `GET http://localhost:8000/api/v1/health`

## Local Frontend Setup (Next.js)

```bash
cd frontend
npm install
npm run dev
```

Frontend runs at `http://localhost:3000`.

## Quality Checks

### Frontend (`frontend/`)

```bash
npm run lint        # ESLint
npm run format:check # Prettier check
npm run typecheck   # TypeScript (tsc --noEmit)
npm run build       # Production Next.js build
```

### Python (repo root)

```bash
ruff check .
ruff format --check .
mypy backend shared agents security_engine workers
pytest
```

### Docker Compose

```bash
docker compose config
docker compose up --build
```

## Coding Conventions

- Keep domain modules isolated under `backend/app/<domain>/`.
- Put cross-service enums and Pydantic/JSON contracts in `shared/`.
- Do not bypass centralized error handling or structured logging in FastAPI routes.
- Format TypeScript/CSS/JSON/Markdown with Prettier and Python with Ruff.
