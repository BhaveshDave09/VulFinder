"""FastAPI application factory and ASGI entrypoint for VulFinder."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.v1.router import api_v1_router
from backend.app.common.errors import register_exception_handlers
from backend.app.common.logging import configure_logging
from backend.app.common.middleware import RequestContextMiddleware
from backend.app.common.settings import Settings, get_settings

logger = logging.getLogger("vulfinder.app")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Startup and shutdown hooks (DB/Redis pools wired in subsequent phases)."""
    logger.info("VulFinder API starting up")
    yield
    logger.info("VulFinder API shutting down")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    app = FastAPI(
        title=f"{cfg.app_name} API",
        version=cfg.app_version,
        description="VulFinder modular FastAPI backend (Phase 2 scaffold).",
        openapi_url=f"{cfg.api_v1_prefix}/openapi.json",
        docs_url=f"{cfg.api_v1_prefix}/docs",
        redoc_url=f"{cfg.api_v1_prefix}/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.dependency_overrides[get_settings] = lambda: cfg
    register_exception_handlers(app)
    app.include_router(api_v1_router, prefix=cfg.api_v1_prefix)

    return app


app = create_app()
