"""Reusable audit log writer for security and tenant events."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from backend.app.database.models import AuditLog


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str | uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    request: Request | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditLog:
    """Append an audit log entry inside the current DB transaction."""
    ip_address: str | None = None
    user_agent: str | None = None
    if request is not None:
        ip_address = request.client.host if request.client else None
        raw_ua = request.headers.get("user-agent")
        user_agent = raw_ua[:512] if raw_ua else None

    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address,
        user_agent=user_agent,
        metadata_json=metadata or {},
    )
    db.add(entry)
    return entry
