"""Shared pytest fixtures for VulFinder."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from backend.app.auth.email import RecordingEmailSender, get_email_sender
from backend.app.common.errors import AppError
from backend.app.common.settings import Settings
from backend.app.database.base import Base
from backend.app.database.session import build_engine, get_db
from backend.app.main import create_app


@pytest.fixture
def test_db_path(tmp_path: Path) -> Path:
    return tmp_path / "vulfinder_test.db"


@pytest.fixture
def test_settings(test_db_path: Path) -> Settings:
    return Settings(
        environment="test",
        log_level="WARNING",
        database_url=f"sqlite:///{test_db_path}",
        cookie_secure=False,
        expose_dev_email_tokens=True,
    )


@pytest.fixture
def db_session_factory(test_settings: Settings) -> Generator[sessionmaker[Session], None, None]:
    engine = build_engine(test_settings.database_url)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    try:
        yield factory
    finally:
        engine.dispose()


@pytest.fixture
def email_sender() -> RecordingEmailSender:
    return RecordingEmailSender()


@pytest.fixture
def app(
    test_settings: Settings,
    db_session_factory: sessionmaker[Session],
    email_sender: RecordingEmailSender,
) -> FastAPI:
    application = create_app(test_settings)

    def override_get_db() -> Generator[Session, None, None]:
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    application.dependency_overrides[get_db] = override_get_db
    application.dependency_overrides[get_email_sender] = lambda: email_sender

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
