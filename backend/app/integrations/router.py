"""GitHub App integration routes and HMAC-verified webhook receiver."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.common.errors import AppError
from backend.app.common.settings import Settings, get_settings
from backend.app.database.models import Integration, Project, Target
from backend.app.database.session import get_db
from backend.app.integrations.github_client import (
    GITHUB_MINIMAL_PERMISSIONS,
    GitHubAppClient,
    create_install_state,
    get_github_client,
    verify_github_webhook_signature,
    verify_install_state,
)
from backend.app.integrations.schemas import (
    GitHubCallbackRequest,
    GitHubInstallUrlResponse,
    GitHubRepositoryResponse,
    IntegrationResponse,
    SelectedTargetSummary,
    SelectRepositoriesRequest,
    WebhookRegisterResponse,
)
from shared.enums import IntegrationProvider, OrganizationRole, TargetType

router = APIRouter(prefix="/integrations", tags=["integrations"])

SUBSCRIBED_WEBHOOK_EVENTS: list[str] = [
    "installation",
    "installation_repositories",
    "push",
]


def _to_integration_response(integration: Integration) -> IntegrationResponse:
    cfg = integration.config_json or {}
    return IntegrationResponse(
        id=integration.id,
        organization_id=integration.organization_id,
        provider=integration.provider,
        external_account_id=integration.external_account_id,
        display_name=integration.display_name,
        is_enabled=integration.is_enabled,
        status=str(cfg.get("status", "active" if integration.is_enabled else "revoked")),
        permissions=dict(cfg.get("permissions", GITHUB_MINIMAL_PERMISSIONS)),
        webhook_registered=bool(cfg.get("webhook_registered", False)),
        config_summary={
            "last_webhook_event": cfg.get("last_webhook_event"),
            "last_webhook_at": cfg.get("last_webhook_at"),
            "revoked_at": cfg.get("revoked_at"),
        },
        created_at=integration.created_at,
        updated_at=integration.updated_at,
    )


def _get_active_github_integration(
    db: Session,
    *,
    org_id: uuid.UUID,
    integration_id: uuid.UUID,
    require_enabled: bool = True,
) -> Integration:
    integration = db.scalar(
        select(Integration).where(
            Integration.id == integration_id,
            Integration.organization_id == org_id,
            Integration.provider == IntegrationProvider.GITHUB.value,
        )
    )
    if integration is None:
        raise AppError(
            "GitHub integration not found.",
            code="NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    if require_enabled and not integration.is_enabled:
        raise AppError(
            "GitHub App installation has been revoked or suspended.",
            code="INSTALLATION_REVOKED",
            status_code=status.HTTP_403_FORBIDDEN,
        )
    return integration


@router.get("", response_model=list[IntegrationResponse])
def list_integrations(
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[IntegrationResponse]:
    items = db.scalars(
        select(Integration)
        .where(Integration.organization_id == tenant.organization.id)
        .order_by(Integration.created_at.desc())
    ).all()
    return [_to_integration_response(item) for item in items]


@router.get("/github/install-url", response_model=GitHubInstallUrlResponse)
def get_github_install_url(
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    settings: Settings = Depends(get_settings),
) -> GitHubInstallUrlResponse:
    state = create_install_state(
        organization_id=tenant.organization.id,
        user_id=tenant.user.id,
        secret_key=settings.secret_key,
        ttl_minutes=settings.github_state_ttl_minutes,
    )
    slug = settings.github_app_slug or "vulfinder-app"
    configured = bool(
        settings.github_app_id
        and (settings.github_app_private_key_pem or settings.github_app_private_key_path)
    )
    install_url = f"https://github.com/apps/{slug}/installations/new?state={state}"
    return GitHubInstallUrlResponse(
        install_url=install_url,
        state=state,
        configured=configured,
        minimal_permissions=GITHUB_MINIMAL_PERMISSIONS,
    )


@router.post(
    "/github/callback",
    response_model=IntegrationResponse,
    status_code=status.HTTP_201_CREATED,
)
def github_install_callback(
    payload: GitHubCallbackRequest,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> IntegrationResponse:
    state_org_id, state_user_id = verify_install_state(
        state=payload.state,
        secret_key=settings.secret_key,
    )
    if state_org_id != tenant.organization.id or state_user_id != tenant.user.id:
        raise AppError(
            "Installation state does not match the authenticated organization or user.",
            code="STATE_MISMATCH",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    existing_other = db.scalar(
        select(Integration).where(
            Integration.provider == IntegrationProvider.GITHUB.value,
            Integration.external_account_id == payload.installation_id,
            Integration.organization_id != tenant.organization.id,
        )
    )
    if existing_other is not None:
        raise AppError(
            "This GitHub installation is already associated with another organization.",
            code="INSTALLATION_ALREADY_BOUND",
            status_code=status.HTTP_409_CONFLICT,
        )

    existing = db.scalar(
        select(Integration).where(
            Integration.organization_id == tenant.organization.id,
            Integration.provider == IntegrationProvider.GITHUB.value,
            Integration.external_account_id == payload.installation_id,
        )
    )
    if existing is not None:
        existing.is_enabled = True
        cfg = dict(existing.config_json or {})
        cfg["status"] = "active"
        cfg["permissions"] = GITHUB_MINIMAL_PERMISSIONS
        cfg.pop("revoked_at", None)
        existing.config_json = cfg
        integration = existing
    else:
        integration = Integration(
            organization_id=tenant.organization.id,
            provider=IntegrationProvider.GITHUB.value,
            external_account_id=payload.installation_id,
            display_name=(payload.display_name or f"GitHub App #{payload.installation_id}").strip(),
            is_enabled=True,
            config_json={
                "status": "active",
                "permissions": GITHUB_MINIMAL_PERMISSIONS,
                "webhook_registered": False,
                "events": SUBSCRIBED_WEBHOOK_EVENTS,
            },
        )
        db.add(integration)
        db.flush()

    record_audit_event(
        db,
        action="integration.github.connected",
        resource_type="integration",
        resource_id=integration.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"installation_id": payload.installation_id},
    )
    db.commit()
    return _to_integration_response(integration)


@router.get(
    "/{integration_id}/repositories",
    response_model=list[GitHubRepositoryResponse],
)
def list_integration_repositories(
    integration_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
    gh_client: GitHubAppClient = Depends(get_github_client),
) -> list[GitHubRepositoryResponse]:
    integration = _get_active_github_integration(
        db,
        org_id=tenant.organization.id,
        integration_id=integration_id,
    )
    repos = gh_client.list_repositories(integration.external_account_id)
    return [
        GitHubRepositoryResponse(
            external_id=r.external_id,
            full_name=r.full_name,
            name=r.name,
            owner_login=r.owner_login,
            html_url=r.html_url,
            private=r.private,
            default_branch=r.default_branch,
            latest_commit_sha=r.latest_commit_sha,
            latest_commit_message=r.latest_commit_message,
            branches=list(r.branches),
        )
        for r in repos
    ]


@router.post(
    "/{integration_id}/repositories/select",
    response_model=list[SelectedTargetSummary],
    status_code=status.HTTP_201_CREATED,
)
def select_repositories(
    integration_id: uuid.UUID,
    payload: SelectRepositoriesRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    gh_client: GitHubAppClient = Depends(get_github_client),
) -> list[SelectedTargetSummary]:
    integration = _get_active_github_integration(
        db,
        org_id=tenant.organization.id,
        integration_id=integration_id,
    )
    project = db.scalar(
        select(Project).where(
            Project.id == payload.project_id,
            Project.organization_id == tenant.organization.id,
        )
    )
    if project is None:
        raise AppError(
            "Project not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )

    created_summaries: list[SelectedTargetSummary] = []
    for full_name in payload.repository_full_names:
        meta = gh_client.get_repository_metadata(integration.external_account_id, full_name.strip())
        existing = db.scalar(
            select(Target).where(
                Target.organization_id == tenant.organization.id,
                Target.project_id == project.id,
                Target.uri == meta.html_url,
            )
        )
        metadata_payload: dict[str, Any] = {
            "provider": "github",
            "integration_id": str(integration.id),
            "installation_id": integration.external_account_id,
            "external_repo_id": meta.external_id,
            "full_name": meta.full_name,
            "owner_login": meta.owner_login,
            "private": meta.private,
            "default_branch": meta.default_branch,
            "branches": list(meta.branches),
            "latest_commit_sha": meta.latest_commit_sha,
            "latest_commit_message": meta.latest_commit_message,
            "authorization_status": "active",
        }
        if existing is not None:
            existing.default_branch = meta.default_branch
            existing.metadata_json = metadata_payload
            target = existing
        else:
            target = Target(
                organization_id=tenant.organization.id,
                project_id=project.id,
                name=meta.full_name,
                target_type=TargetType.REPOSITORY.value,
                uri=meta.html_url,
                default_branch=meta.default_branch,
                metadata_json=metadata_payload,
            )
            db.add(target)
            db.flush()

        created_summaries.append(
            SelectedTargetSummary(
                target_id=target.id,
                project_id=target.project_id,
                name=target.name,
                uri=target.uri,
                default_branch=target.default_branch,
                latest_commit_sha=meta.latest_commit_sha,
            )
        )

    record_audit_event(
        db,
        action="integration.github.repositories_selected",
        resource_type="integration",
        resource_id=integration.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"count": len(created_summaries)},
    )
    db.commit()
    return created_summaries


@router.post("/{integration_id}/webhooks/register", response_model=WebhookRegisterResponse)
def register_github_webhook(
    integration_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> WebhookRegisterResponse:
    integration = _get_active_github_integration(
        db,
        org_id=tenant.organization.id,
        integration_id=integration_id,
    )
    if not settings.github_webhook_secret:
        raise AppError(
            "GITHUB_WEBHOOK_SECRET is not configured on this server.",
            code="INTEGRATION_NOT_CONFIGURED",
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        )

    webhook_url = (
        str(request.base_url).rstrip("/") + f"{settings.api_v1_prefix}/integrations/github/webhook"
    )
    cfg = dict(integration.config_json or {})
    cfg["webhook_registered"] = True
    cfg["webhook_url"] = webhook_url
    cfg["events"] = SUBSCRIBED_WEBHOOK_EVENTS
    integration.config_json = cfg
    record_audit_event(
        db,
        action="integration.github.webhook_registered",
        resource_type="integration",
        resource_id=integration.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return WebhookRegisterResponse(
        integration_id=integration.id,
        webhook_url=webhook_url,
        webhook_registered=True,
        events=SUBSCRIBED_WEBHOOK_EVENTS,
        signature_header="X-Hub-Signature-256",
    )


def _revoke_integration_and_targets(db: Session, integration: Integration) -> None:
    now_iso = datetime.now(UTC).isoformat()
    integration.is_enabled = False
    cfg = dict(integration.config_json or {})
    cfg["status"] = "revoked"
    cfg["revoked_at"] = now_iso
    integration.config_json = cfg

    targets = db.scalars(
        select(Target).where(
            Target.organization_id == integration.organization_id,
            Target.target_type == TargetType.REPOSITORY.value,
        )
    ).all()
    for target in targets:
        meta = dict(target.metadata_json or {})
        if meta.get("integration_id") == str(integration.id):
            meta["authorization_status"] = "revoked"
            meta["revoked_at"] = now_iso
            target.metadata_json = meta


@router.post("/{integration_id}/revoke", response_model=IntegrationResponse)
def revoke_integration(
    integration_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
) -> IntegrationResponse:
    integration = _get_active_github_integration(
        db,
        org_id=tenant.organization.id,
        integration_id=integration_id,
        require_enabled=False,
    )
    _revoke_integration_and_targets(db, integration)
    record_audit_event(
        db,
        action="integration.github.revoked",
        resource_type="integration",
        resource_id=integration.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return _to_integration_response(integration)


@router.post("/github/webhook")
async def github_webhook_receiver(
    request: Request,
    x_github_event: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    if not verify_github_webhook_signature(
        payload_body=raw_body,
        signature_header=x_hub_signature_256,
        webhook_secret=settings.github_webhook_secret,
    ):
        raise AppError(
            "Invalid GitHub webhook signature.",
            code="INVALID_WEBHOOK_SIGNATURE",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise AppError(
            "Malformed JSON webhook payload.",
            code="INVALID_WEBHOOK_PAYLOAD",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc

    installation_obj = payload.get("installation") or {}
    installation_id = str(installation_obj.get("id", ""))
    event_name = (x_github_event or "unknown").lower()
    action = str(payload.get("action", "")).lower()

    integration = (
        db.scalar(
            select(Integration).where(
                Integration.provider == IntegrationProvider.GITHUB.value,
                Integration.external_account_id == installation_id,
            )
        )
        if installation_id
        else None
    )

    if integration is not None:
        now_iso = datetime.now(UTC).isoformat()
        cfg = dict(integration.config_json or {})
        cfg["last_webhook_event"] = f"{event_name}.{action}" if action else event_name
        cfg["last_webhook_at"] = now_iso
        integration.config_json = cfg

        if event_name == "installation" and action in {"deleted", "suspend"}:
            _revoke_integration_and_targets(db, integration)
        elif event_name == "installation" and action == "unsuspend":
            integration.is_enabled = True
            cfg = dict(integration.config_json or {})
            cfg["status"] = "active"
            cfg.pop("revoked_at", None)
            integration.config_json = cfg
        elif event_name == "push":
            repo_obj = payload.get("repository") or {}
            repo_url = str(repo_obj.get("html_url", ""))
            after_sha = str(payload.get("after", ""))
            if repo_url and after_sha:
                target = db.scalar(
                    select(Target).where(
                        Target.organization_id == integration.organization_id,
                        Target.uri == repo_url,
                    )
                )
                if target is not None:
                    meta = dict(target.metadata_json or {})
                    meta["latest_commit_sha"] = after_sha
                    target.metadata_json = meta

        record_audit_event(
            db,
            action=f"webhook.github.{event_name}",
            resource_type="integration",
            resource_id=integration.id,
            organization_id=integration.organization_id,
            request=request,
            metadata={"event": event_name, "action": action},
        )
        db.commit()

    return {"accepted": True, "event": event_name, "matched_integration": integration is not None}
