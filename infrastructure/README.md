# infrastructure/

Container build definitions and future deployment manifests for VulFinder.

- `docker/Dockerfile.backend` — Non-root FastAPI API container.
- `docker/Dockerfile.worker` — Non-root background worker container.
- `docker/Dockerfile.frontend` — Multi-stage Next.js standalone container.

Root Compose orchestration lives in `../docker-compose.yml`.
