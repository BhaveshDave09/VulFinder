"""Authentication API routes: register, login, logout, verify, reset, profile."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import (
    AuthContext,
    _as_utc,
    clear_auth_cookies,
    get_auth_context,
    set_auth_cookies,
)
from backend.app.auth.email import OutboundEmail, RecordingEmailSender, get_email_sender
from backend.app.auth.schemas import (
    AuthSessionResponse,
    ForgotPasswordRequest,
    LoginRequest,
    MembershipSummary,
    MessageResponse,
    RegisterRequest,
    ResetPasswordRequest,
    UpdateProfileRequest,
    UserPublic,
    VerifyEmailRequest,
)
from backend.app.auth.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    normalize_email,
    password_needs_rehash,
    verify_password,
)
from backend.app.common.errors import AppError
from backend.app.common.settings import Settings, get_settings
from backend.app.database.models import (
    AuthToken,
    Organization,
    OrganizationMembership,
    User,
    UserSession,
)
from backend.app.database.session import get_db
from shared.enums import AuthTokenPurpose, OrganizationRole

router = APIRouter(prefix="/auth", tags=["auth"])


def _user_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        email_verified=user.email_verified,
        is_active=user.is_active,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


def _list_memberships(db: Session, user_id: uuid.UUID) -> list[MembershipSummary]:
    rows = db.execute(
        select(OrganizationMembership, Organization)
        .join(Organization, Organization.id == OrganizationMembership.organization_id)
        .where(
            OrganizationMembership.user_id == user_id,
            Organization.is_active.is_(True),
        )
        .order_by(Organization.name.asc())
    ).all()
    return [
        MembershipSummary(
            membership_id=membership.id,
            organization_id=org.id,
            organization_name=org.name,
            organization_slug=org.slug,
            role=OrganizationRole(membership.role),
        )
        for membership, org in rows
    ]


def _create_session(
    db: Session,
    *,
    user: User,
    request: Request,
    settings: Settings,
    active_org_id: uuid.UUID | None,
) -> tuple[UserSession, str]:
    raw_token = generate_opaque_token(32)
    csrf_token = generate_opaque_token(24)
    now = datetime.now(UTC)
    expires_at = now + timedelta(hours=settings.session_ttl_hours)

    raw_ua = request.headers.get("user-agent")
    session = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        csrf_token=csrf_token,
        active_organization_id=active_org_id,
        ip_address=request.client.host if request.client else None,
        user_agent=raw_ua[:512] if raw_ua else None,
        expires_at=expires_at,
        last_seen_at=now,
    )
    db.add(session)
    db.flush()
    return session, raw_token


def _issue_auth_token(
    db: Session,
    *,
    user: User,
    purpose: AuthTokenPurpose,
    ttl: timedelta,
) -> str:
    # Invalidate prior unused tokens for the same purpose.
    now = datetime.now(UTC)
    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == purpose.value,
            AuthToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    raw_token = generate_opaque_token(32)
    db.add(
        AuthToken(
            user_id=user.id,
            purpose=purpose.value,
            token_hash=hash_token(raw_token),
            expires_at=now + ttl,
        )
    )
    return raw_token


def _consume_auth_token(
    db: Session,
    *,
    raw_token: str,
    purpose: AuthTokenPurpose,
) -> AuthToken:
    token = db.scalar(
        select(AuthToken).where(
            AuthToken.token_hash == hash_token(raw_token),
            AuthToken.purpose == purpose.value,
        )
    )
    now = datetime.now(UTC)
    if token is None or token.used_at is not None or _as_utc(token.expires_at) <= now:
        raise AppError(
            "Token is invalid, expired, or has already been used.",
            code="INVALID_TOKEN",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    token.used_at = now
    return token


def _session_payload(
    db: Session,
    user: User,
    session: UserSession,
) -> AuthSessionResponse:
    memberships = _list_memberships(db, user.id)
    active_org_id = session.active_organization_id
    valid_org_ids = {m.organization_id for m in memberships}
    if active_org_id not in valid_org_ids:
        active_org_id = memberships[0].organization_id if memberships else None
    return AuthSessionResponse(
        user=_user_public(user),
        active_organization_id=active_org_id,
        memberships=memberships,
        csrf_token=session.csrf_token,
        session_expires_at=_as_utc(session.expires_at),
    )


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    email_sender: RecordingEmailSender = Depends(get_email_sender),
) -> AuthSessionResponse:
    email = normalize_email(payload.email)
    existing = db.scalar(select(User).where(User.email == email))
    if existing is not None:
        raise AppError(
            "An account with this email already exists.",
            code="EMAIL_ALREADY_REGISTERED",
            status_code=status.HTTP_409_CONFLICT,
        )

    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=True,
        email_verified=False,
        last_login_at=datetime.now(UTC),
    )
    db.add(user)
    db.flush()

    verify_token = _issue_auth_token(
        db,
        user=user,
        purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
        ttl=timedelta(hours=settings.email_verify_token_ttl_hours),
    )
    session, raw_session_token = _create_session(
        db,
        user=user,
        request=request,
        settings=settings,
        active_org_id=None,
    )
    record_audit_event(
        db,
        action="user.registered",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        request=request,
    )
    db.commit()

    action_url = f"{settings.frontend_base_url.rstrip('/')}/verify-email?token={verify_token}"
    email_sender.send(
        OutboundEmail(
            to_email=user.email,
            subject="Verify your VulFinder email address",
            body_text=f"Verify your email by opening: {action_url}",
            action_url=action_url,
            token=verify_token if settings.environment in {"development", "test"} else None,
        )
    )
    set_auth_cookies(
        response,
        settings=settings,
        raw_session_token=raw_session_token,
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
    )
    return _session_payload(db, user, session)


@router.post("/login", response_model=AuthSessionResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    email = normalize_email(payload.email)
    user = db.scalar(select(User).where(User.email == email))
    if (
        user is None
        or not user.is_active
        or not verify_password(user.password_hash, payload.password)
    ):
        record_audit_event(
            db,
            action="auth.login.failed",
            resource_type="user",
            actor_user_id=user.id if user is not None else None,
            request=request,
            metadata={"email": email},
        )
        db.commit()
        raise AppError(
            "Invalid email or password.",
            code="INVALID_CREDENTIALS",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)

    user.last_login_at = datetime.now(UTC)
    memberships = _list_memberships(db, user.id)
    active_org_id = memberships[0].organization_id if memberships else None

    session, raw_session_token = _create_session(
        db,
        user=user,
        request=request,
        settings=settings,
        active_org_id=active_org_id,
    )
    record_audit_event(
        db,
        action="auth.login.succeeded",
        resource_type="session",
        resource_id=session.id,
        organization_id=active_org_id,
        actor_user_id=user.id,
        request=request,
    )
    db.commit()

    set_auth_cookies(
        response,
        settings=settings,
        raw_session_token=raw_session_token,
        csrf_token=session.csrf_token,
        expires_at=session.expires_at,
    )
    return _session_payload(db, user, session)


@router.post("/logout", response_model=MessageResponse)
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    auth.session.revoked_at = datetime.now(UTC)
    record_audit_event(
        db,
        action="auth.logout",
        resource_type="session",
        resource_id=auth.session.id,
        organization_id=auth.session.active_organization_id,
        actor_user_id=auth.user.id,
        request=request,
    )
    db.commit()
    clear_auth_cookies(response, settings=settings)
    return MessageResponse(message="Logged out successfully.")


@router.get("/me", response_model=AuthSessionResponse)
def get_me(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> AuthSessionResponse:
    return _session_payload(db, auth.user, auth.session)


@router.patch("/me", response_model=UserPublic)
def update_profile(
    payload: UpdateProfileRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> UserPublic:
    auth.user.full_name = payload.full_name.strip()
    record_audit_event(
        db,
        action="user.profile_updated",
        resource_type="user",
        resource_id=auth.user.id,
        organization_id=auth.session.active_organization_id,
        actor_user_id=auth.user.id,
        request=request,
    )
    db.commit()
    return _user_public(auth.user)


@router.post("/verify-email", response_model=MessageResponse)
def verify_email(
    payload: VerifyEmailRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> MessageResponse:
    token = _consume_auth_token(
        db,
        raw_token=payload.token,
        purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
    )
    user = db.get(User, token.user_id)
    if user is None:
        raise AppError(
            "Account not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )
    user.email_verified = True
    user.email_verified_at = datetime.now(UTC)
    record_audit_event(
        db,
        action="auth.email_verified",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        request=request,
    )
    db.commit()
    return MessageResponse(message="Email verified successfully.")


@router.post("/resend-verification", response_model=MessageResponse)
def resend_verification(
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    email_sender: RecordingEmailSender = Depends(get_email_sender),
) -> MessageResponse:
    if auth.user.email_verified:
        return MessageResponse(message="Email is already verified.")

    verify_token = _issue_auth_token(
        db,
        user=auth.user,
        purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
        ttl=timedelta(hours=settings.email_verify_token_ttl_hours),
    )
    record_audit_event(
        db,
        action="auth.email_verification_requested",
        resource_type="user",
        resource_id=auth.user.id,
        actor_user_id=auth.user.id,
        request=request,
    )
    db.commit()

    action_url = f"{settings.frontend_base_url.rstrip('/')}/verify-email?token={verify_token}"
    email_sender.send(
        OutboundEmail(
            to_email=auth.user.email,
            subject="Verify your VulFinder email address",
            body_text=f"Verify your email by opening: {action_url}",
            action_url=action_url,
            token=verify_token if settings.environment in {"development", "test"} else None,
        )
    )
    dev_token = (
        verify_token
        if settings.expose_dev_email_tokens and settings.environment in {"development", "test"}
        else None
    )
    return MessageResponse(message="Verification email queued.", dev_token=dev_token)


@router.post("/forgot-password", response_model=MessageResponse)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    email_sender: RecordingEmailSender = Depends(get_email_sender),
) -> MessageResponse:
    email = normalize_email(payload.email)
    user = db.scalar(select(User).where(User.email == email, User.is_active.is_(True)))
    dev_token: str | None = None

    if user is not None:
        reset_token = _issue_auth_token(
            db,
            user=user,
            purpose=AuthTokenPurpose.PASSWORD_RESET,
            ttl=timedelta(minutes=settings.password_reset_token_ttl_minutes),
        )
        record_audit_event(
            db,
            action="auth.password_reset.requested",
            resource_type="user",
            resource_id=user.id,
            actor_user_id=user.id,
            request=request,
        )
        db.commit()
        action_url = f"{settings.frontend_base_url.rstrip('/')}/reset-password?token={reset_token}"
        email_sender.send(
            OutboundEmail(
                to_email=user.email,
                subject="Reset your VulFinder password",
                body_text=f"Reset your password by opening: {action_url}",
                action_url=action_url,
                token=reset_token if settings.environment in {"development", "test"} else None,
            )
        )
        if settings.expose_dev_email_tokens and settings.environment in {"development", "test"}:
            dev_token = reset_token

    # Always return generic message to avoid account enumeration.
    return MessageResponse(
        message="If an account exists for that email, a password reset link has been sent.",
        dev_token=dev_token,
    )


@router.post("/reset-password", response_model=MessageResponse)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    token = _consume_auth_token(
        db,
        raw_token=payload.token,
        purpose=AuthTokenPurpose.PASSWORD_RESET,
    )
    user = db.get(User, token.user_id)
    if user is None or not user.is_active:
        raise AppError(
            "Account not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )

    now = datetime.now(UTC)
    user.password_hash = hash_password(payload.new_password)

    # Revoke every active session for this user after password reset.
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    record_audit_event(
        db,
        action="auth.password_reset.completed",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        request=request,
    )
    db.commit()
    clear_auth_cookies(response, settings=settings)
    return MessageResponse(message="Password updated successfully. Please log in again.")
