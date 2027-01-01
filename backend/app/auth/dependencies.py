"""Authentication, session verification, CSRF protection, and RBAC dependencies."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import Depends, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.security import constant_time_equal, hash_token
from backend.app.common.errors import AppError
from backend.app.common.settings import Settings, get_settings
from backend.app.database.models import (
    Organization,
    OrganizationMembership,
    User,
    UserSession,
)
from backend.app.database.session import get_db, set_tenant_rls_context
from shared.enums import OrganizationRole

UNSAFE_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _as_utc(value: datetime) -> datetime:
    """Normalize naive datetimes (e.g. from SQLite) to UTC-aware."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: UserSession


@dataclass(frozen=True)
class TenantContext:
    user: User
    session: UserSession
    organization: Organization
    membership: OrganizationMembership
    role: OrganizationRole


def set_auth_cookies(
    response: Response,
    *,
    settings: Settings,
    raw_session_token: str,
    csrf_token: str,
    expires_at: datetime,
) -> None:
    """Set HTTP-only session cookie and double-submit CSRF cookie."""
    max_age = max(0, int((_as_utc(expires_at) - datetime.now(UTC)).total_seconds()))
    secure = settings.effective_cookie_secure

    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite=settings.cookie_samesite,
        path="/",
        domain=settings.cookie_domain,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite=settings.cookie_samesite,
        path="/",
        domain=settings.cookie_domain,
    )


def clear_auth_cookies(response: Response, *, settings: Settings) -> None:
    """Remove session and CSRF cookies."""
    response.delete_cookie(
        key=settings.session_cookie_name, path="/", domain=settings.cookie_domain
    )
    response.delete_cookie(key=settings.csrf_cookie_name, path="/", domain=settings.cookie_domain)


def _enforce_csrf(request: Request, session: UserSession) -> None:
    """Require matching X-CSRF-Token header on state-changing cookie-authenticated calls."""
    if request.method not in UNSAFE_HTTP_METHODS:
        return
    header_token = request.headers.get("X-CSRF-Token", "").strip()
    if not header_token or not constant_time_equal(header_token, session.csrf_token):
        raise AppError(
            "Invalid or missing CSRF token.",
            code="CSRF_INVALID",
            status_code=status.HTTP_403_FORBIDDEN,
        )


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Resolve authenticated user from HTTP-only opaque session cookie."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        raise AppError(
            "Authentication required.",
            code="UNAUTHENTICATED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    token_digest = hash_token(raw_token)
    session = db.scalar(select(UserSession).where(UserSession.token_hash == token_digest))
    now = datetime.now(UTC)

    if session is None or session.revoked_at is not None:
        raise AppError(
            "Session is invalid or has been revoked.",
            code="SESSION_INVALID",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if _as_utc(session.expires_at) <= now:
        session.revoked_at = now
        db.commit()
        raise AppError(
            "Session has expired. Please log in again.",
            code="SESSION_EXPIRED",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    user = db.get(User, session.user_id)
    if user is None or not user.is_active:
        raise AppError(
            "User account is inactive or not found.",
            code="ACCOUNT_INACTIVE",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    _enforce_csrf(request, session)

    session.last_seen_at = now
    db.commit()
    return AuthContext(user=user, session=session)


def resolve_tenant_context(
    db: Session,
    auth: AuthContext,
    organization_id: uuid.UUID,
) -> TenantContext:
    """Verify active membership in organization and activate PostgreSQL RLS context."""
    row = db.execute(
        select(OrganizationMembership, Organization)
        .join(Organization, Organization.id == OrganizationMembership.organization_id)
        .where(
            OrganizationMembership.organization_id == organization_id,
            OrganizationMembership.user_id == auth.user.id,
            Organization.is_active.is_(True),
        )
    ).first()

    if row is None:
        raise AppError(
            "You do not have access to this organization.",
            code="ORGANIZATION_FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    membership, org = row
    set_tenant_rls_context(db, org.id)
    return TenantContext(
        user=auth.user,
        session=auth.session,
        organization=org,
        membership=membership,
        role=OrganizationRole(membership.role),
    )


def get_tenant_context(
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> TenantContext:
    """Resolve current tenant from `X-Organization-Id` header or active session org."""
    header_org = request.headers.get("X-Organization-Id", "").strip()
    org_id: uuid.UUID | None = None
    if header_org:
        try:
            org_id = uuid.UUID(header_org)
        except ValueError as exc:
            raise AppError(
                "Invalid X-Organization-Id header.",
                code="INVALID_ORGANIZATION_ID",
                status_code=status.HTTP_400_BAD_REQUEST,
            ) from exc
    elif auth.session.active_organization_id is not None:
        org_id = auth.session.active_organization_id
    else:
        raise AppError(
            "No active organization selected.",
            code="ORGANIZATION_REQUIRED",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return resolve_tenant_context(db, auth, org_id)


def require_roles(
    *allowed_roles: OrganizationRole,
) -> Callable[[TenantContext], TenantContext]:
    """Dependency factory enforcing RBAC roles within the active tenant."""
    allowed = frozenset(allowed_roles)

    def _checker(tenant: TenantContext = Depends(get_tenant_context)) -> TenantContext:
        if tenant.role not in allowed:
            raise AppError(
                "Insufficient organization permissions for this action.",
                code="FORBIDDEN",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        return tenant

    return _checker
