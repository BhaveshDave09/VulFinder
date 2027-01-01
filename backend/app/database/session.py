"""SQLAlchemy engine/session management and PostgreSQL RLS tenant context helper."""

from __future__ import annotations

import uuid
from collections.abc import Generator

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker

from backend.app.common.settings import Settings, get_settings


def _configure_sqlite_foreign_keys(engine: Engine) -> None:
    if engine.dialect.name != "sqlite":
        return

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def build_engine(database_url: str) -> Engine:
    """Create a configured SQLAlchemy engine for PostgreSQL or SQLite test runs."""
    connect_args: dict[str, object] = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    engine = create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    _configure_sqlite_foreign_keys(engine)
    return engine


_engine_cache: dict[str, Engine] = {}
_session_factory_cache: dict[str, sessionmaker[Session]] = {}


def get_engine(settings: Settings | None = None) -> Engine:
    cfg = settings or get_settings()
    if cfg.database_url not in _engine_cache:
        _engine_cache[cfg.database_url] = build_engine(cfg.database_url)
    return _engine_cache[cfg.database_url]


def get_session_factory(settings: Settings | None = None) -> sessionmaker[Session]:
    cfg = settings or get_settings()
    if cfg.database_url not in _session_factory_cache:
        _session_factory_cache[cfg.database_url] = sessionmaker(
            bind=get_engine(cfg),
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
    return _session_factory_cache[cfg.database_url]


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session per request."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def set_tenant_rls_context(db: Session, organization_id: uuid.UUID | None) -> None:
    """Set transaction-local PostgreSQL RLS GUC `app.current_org_id`.

    No-op on non-PostgreSQL dialects (e.g., SQLite unit tests).
    """
    bind = db.get_bind()
    if bind.dialect.name != "postgresql":
        return
    value = str(organization_id) if organization_id is not None else ""
    db.execute(text("SELECT set_config('app.current_org_id', :org_id, true)"), {"org_id": value})
