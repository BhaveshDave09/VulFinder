"""Shared pytest fixtures for VulFinder."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.common.errors import AppError
from backend.app.common.settings import Settings
from backend.app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    return Settings(environment="test", log_level="WARNING")


@pytest.fixture
def app(test_settings: Settings) -> FastAPI:
    application = create_app(test_settings)

    @application.get("/api/v1/_test/app-error")
    async def raise_app_error() -> None:
        raise AppError("Forbidden test error", code="TEST_FORBIDDEN", status_code=403)

    @application.get("/api/v1/_test/crash")
    async def raise_unexpected() -> None:
        raise RuntimeError("sensitive internal detail")

    return application


@pytest.fixture
def client(app: FastAPI) -> TestClient:
    return TestClient(app, raise_server_exceptions=False)
