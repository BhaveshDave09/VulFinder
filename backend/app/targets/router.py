"""Target management routes for live websites (verification/scope/gate) & GitHub repos."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.common.errors import AppError
from backend.app.common.settings import Settings, get_settings
from backend.app.database.models import Integration, Project, Target
from backend.app.database.session import get_db
from backend.app.integrations.github_client import GitHubAppClient, get_github_client
from backend.app.targets.schemas import (
    AuthorizeScanRequest,
    AuthorizeScanResponse,
    RegisterWebsiteTargetRequest,
    TargetResponse,
    UpdateTargetScopeRequest,
    VerifyTargetResponse,
)
from backend.app.targets.verification import (
    DNS_VERIFICATION_PREFIX,
    HTTP_VERIFICATION_PATH,
    SystemTxtResolver,
    TxtResolver,
    authorize_dynamic_scan,
    expected_txt_record_value,
    verify_dns_txt,
    verify_http_file,
)
from security_engine.network_guard import (
    DnsResolver,
    EgressBlockedError,
    SystemDnsResolver,
    normalize_hostname,
    validate_destination,
    validate_url_syntax,
)
from shared.enums import (
    OrganizationRole,
    TargetType,
    TargetVerificationMethod,
    TargetVerificationStatus,
)

router = APIRouter(prefix="/targets", tags=["targets"])


def get_dns_resolver() -> DnsResolver:
    return SystemDnsResolver()


def get_txt_resolver() -> TxtResolver:
    return SystemTxtResolver()


def get_http_verifier_client() -> httpx.Client | None:
    return None


def _to_target_response(target: Target) -> TargetResponse:
    meta = dict(target.metadata_json or {})
    token = meta.get("verification_token")
    domain = meta.get("domain")
    method = meta.get("verification_method")
    instructions: dict[str, str] | None = None
    if token and domain and target.target_type in {TargetType.WEB_APP.value, TargetType.API.value}:
        expected_val = expected_txt_record_value(str(token))
        if method == TargetVerificationMethod.DNS_TXT.value:
            instructions = {
                "record_type": "TXT",
                "host": f"{DNS_VERIFICATION_PREFIX}.{domain}",
                "value": expected_val,
            }
        else:
            instructions = {
                "url": f"{target.uri.rstrip('/')}{HTTP_VERIFICATION_PATH}",
                "body": expected_val,
            }

    # Never leak raw verification token inside generic metadata_summary when already verified.
    summary: dict[str, Any] = {
        k: v
        for k, v in meta.items()
        if k
        not in {
            "verification_token",
            "verification_status",
            "verification_method",
            "allowed_hosts",
            "allowed_paths",
            "scan_policy",
            "authorized_until",
        }
    }
    return TargetResponse(
        id=target.id,
        organization_id=target.organization_id,
        project_id=target.project_id,
        name=target.name,
        target_type=target.target_type,
        uri=target.uri,
        default_branch=target.default_branch,
        verification_status=meta.get("verification_status"),
        verification_method=method,
        verification_instructions=instructions
        if meta.get("verification_status") != TargetVerificationStatus.VERIFIED.value
        else None,
        allowed_hosts=list(meta.get("allowed_hosts") or []),
        allowed_paths=list(meta.get("allowed_paths") or []),
        scan_policy=meta.get("scan_policy"),
        authorized_until=meta.get("authorized_until"),
        metadata_summary=summary,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


def _get_org_target(db: Session, org_id: uuid.UUID, target_id: uuid.UUID) -> Target:
    target = db.scalar(
        select(Target).where(Target.id == target_id, Target.organization_id == org_id)
    )
    if target is None:
        raise AppError("Target not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)
    return target


@router.get("", response_model=list[TargetResponse])
def list_targets(
    project_id: uuid.UUID | None = Query(default=None),
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[TargetResponse]:
    stmt = select(Target).where(Target.organization_id == tenant.organization.id)
    if project_id is not None:
        stmt = stmt.where(Target.project_id == project_id)
    items = db.scalars(stmt.order_by(Target.created_at.desc())).all()
    return [_to_target_response(item) for item in items]


@router.post("/website", response_model=TargetResponse, status_code=status.HTTP_201_CREATED)
def register_website_target(
    payload: RegisterWebsiteTargetRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    dns_resolver: DnsResolver = Depends(get_dns_resolver),
) -> TargetResponse:
    if payload.target_type not in {TargetType.WEB_APP, TargetType.API}:
        raise AppError(
            "Website registration only supports web_app or api target types.",
            code="INVALID_TARGET_TYPE",
            status_code=status.HTTP_400_BAD_REQUEST,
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

    try:
        scheme, domain, port, _path = validate_url_syntax(payload.url)
        validate_destination(payload.url, resolver=dns_resolver)
    except EgressBlockedError as exc:
        raise AppError(exc.message, code=exc.code, status_code=status.HTTP_400_BAD_REQUEST) from exc

    parsed = urlparse(payload.url.strip())
    canonical_base = (
        f"{scheme}://{domain}"
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
        else f"{scheme}://{domain}:{port}"
    )
    if parsed.path and parsed.path != "/":
        canonical_uri = f"{canonical_base}{parsed.path.rstrip('/')}"
    else:
        canonical_uri = canonical_base

    existing = db.scalar(
        select(Target).where(
            Target.organization_id == tenant.organization.id,
            Target.project_id == project.id,
            Target.uri == canonical_uri,
        )
    )
    if existing is not None:
        raise AppError(
            "This website target is already registered in the project.",
            code="TARGET_EXISTS",
            status_code=status.HTTP_409_CONFLICT,
        )

    allowed_hosts = [normalize_hostname(h) for h in payload.allowed_hosts if h.strip()]
    if not allowed_hosts:
        allowed_hosts = [domain]
    allowed_paths = [
        p.strip() if p.strip().startswith("/") else f"/{p.strip()}"
        for p in payload.allowed_paths
        if p.strip()
    ] or ["/"]

    ttl_days = payload.authorized_days or settings.target_verification_ttl_days
    authorized_until = (datetime.now(UTC) + timedelta(days=ttl_days)).isoformat()
    verification_token = secrets.token_urlsafe(24)

    target = Target(
        organization_id=tenant.organization.id,
        project_id=project.id,
        name=payload.name.strip(),
        target_type=payload.target_type.value,
        uri=canonical_uri,
        metadata_json={
            "provider": "website",
            "domain": domain,
            "base_url": canonical_base,
            "verification_method": payload.verification_method.value,
            "verification_status": TargetVerificationStatus.PENDING.value,
            "verification_token": verification_token,
            "allowed_hosts": allowed_hosts,
            "allowed_paths": allowed_paths,
            "scan_policy": payload.scan_policy.value,
            "authorized_until": authorized_until,
        },
    )
    db.add(target)
    db.flush()
    record_audit_event(
        db,
        action="target.website.registered",
        resource_type="target",
        resource_id=target.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"domain": domain, "scan_policy": payload.scan_policy.value},
    )
    db.commit()
    return _to_target_response(target)


@router.get("/{target_id}", response_model=TargetResponse)
def get_target(
    target_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> TargetResponse:
    return _to_target_response(_get_org_target(db, tenant.organization.id, target_id))


@router.patch("/{target_id}/scope", response_model=TargetResponse)
def update_target_scope(
    target_id: uuid.UUID,
    payload: UpdateTargetScopeRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> TargetResponse:
    target = _get_org_target(db, tenant.organization.id, target_id)
    meta = dict(target.metadata_json or {})

    if payload.allowed_hosts is not None:
        cleaned_hosts = [normalize_hostname(h) for h in payload.allowed_hosts if h.strip()]
        if not cleaned_hosts:
            raise AppError(
                "At least one allowed host is required.",
                code="INVALID_SCOPE",
                status_code=status.HTTP_400_BAD_REQUEST,
            )
        meta["allowed_hosts"] = cleaned_hosts
    if payload.allowed_paths is not None:
        meta["allowed_paths"] = [
            p.strip() if p.strip().startswith("/") else f"/{p.strip()}"
            for p in payload.allowed_paths
            if p.strip()
        ] or ["/"]
    if payload.scan_policy is not None:
        meta["scan_policy"] = payload.scan_policy.value
    if payload.authorized_until is not None:
        meta["authorized_until"] = payload.authorized_until.astimezone(UTC).isoformat()

    target.metadata_json = meta
    record_audit_event(
        db,
        action="target.scope_updated",
        resource_type="target",
        resource_id=target.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return _to_target_response(target)


@router.post("/{target_id}/verify", response_model=VerifyTargetResponse)
def verify_target_ownership(
    target_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    dns_resolver: DnsResolver = Depends(get_dns_resolver),
    txt_resolver: TxtResolver = Depends(get_txt_resolver),
    http_client: httpx.Client | None = Depends(get_http_verifier_client),
) -> VerifyTargetResponse:
    target = _get_org_target(db, tenant.organization.id, target_id)
    if target.target_type not in {TargetType.WEB_APP.value, TargetType.API.value}:
        raise AppError(
            "Ownership verification applies only to live website/API targets.",
            code="INVALID_TARGET_TYPE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    meta = dict(target.metadata_json or {})
    if meta.get("verification_status") == TargetVerificationStatus.REVOKED.value:
        raise AppError(
            "Target authorization was revoked; register a new target to re-authorize.",
            code="AUTHORIZATION_REVOKED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    domain = str(meta.get("domain", ""))
    token = str(meta.get("verification_token", ""))
    method = str(meta.get("verification_method", TargetVerificationMethod.DNS_TXT.value))
    base_url = str(meta.get("base_url", target.uri))

    if method == TargetVerificationMethod.HTTP_FILE.value:
        result = verify_http_file(
            base_url=base_url,
            domain=domain,
            token=token,
            dns_resolver=dns_resolver,
            http_client=http_client,
        )
    else:
        result = verify_dns_txt(domain=domain, token=token, txt_resolver=txt_resolver)

    if result.verified:
        meta["verification_status"] = TargetVerificationStatus.VERIFIED.value
        meta["verified_at"] = datetime.now(UTC).isoformat()
        target.metadata_json = meta

    record_audit_event(
        db,
        action="target.ownership_verification",
        resource_type="target",
        resource_id=target.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"verified": result.verified, "method": method},
    )
    db.commit()
    return VerifyTargetResponse(
        target_id=target.id,
        verified=result.verified,
        verification_status=str(meta.get("verification_status", "pending")),
        detail=result.detail,
        resolved_ips=list(result.resolved_ips),
    )


@router.post("/{target_id}/revoke", response_model=TargetResponse)
def revoke_target_authorization(
    target_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
) -> TargetResponse:
    target = _get_org_target(db, tenant.organization.id, target_id)
    meta = dict(target.metadata_json or {})
    meta["verification_status"] = TargetVerificationStatus.REVOKED.value
    meta["authorization_status"] = "revoked"
    meta["revoked_at"] = datetime.now(UTC).isoformat()
    target.metadata_json = meta

    record_audit_event(
        db,
        action="target.authorization_revoked",
        resource_type="target",
        resource_id=target.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return _to_target_response(target)


@router.post("/{target_id}/authorize-scan", response_model=AuthorizeScanResponse)
def authorize_scan_endpoint(
    target_id: uuid.UUID,
    payload: AuthorizeScanRequest,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
    dns_resolver: DnsResolver = Depends(get_dns_resolver),
) -> AuthorizeScanResponse:
    target = db.scalar(
        select(Target).where(
            Target.id == target_id,
            Target.organization_id == tenant.organization.id,
        )
    )
    decision = authorize_dynamic_scan(
        target=target,
        requested_url=payload.requested_url,
        requested_profile=payload.requested_profile,
        dns_resolver=dns_resolver,
    )
    return AuthorizeScanResponse(
        authorized=decision.authorized,
        reason_code=decision.reason_code,
        message=decision.message,
        resolved_ips=list(decision.resolved_ips),
    )


@router.post("/{target_id}/refresh", response_model=TargetResponse)
def refresh_github_target(
    target_id: uuid.UUID,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    gh_client: GitHubAppClient = Depends(get_github_client),
) -> TargetResponse:
    target = _get_org_target(db, tenant.organization.id, target_id)
    meta = dict(target.metadata_json or {})
    integration_id_raw = meta.get("integration_id")
    if target.target_type != TargetType.REPOSITORY.value or not integration_id_raw:
        raise AppError(
            "Target is not linked to a GitHub App installation.",
            code="INVALID_TARGET_TYPE",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    integration = db.scalar(
        select(Integration).where(
            Integration.id == uuid.UUID(str(integration_id_raw)),
            Integration.organization_id == tenant.organization.id,
        )
    )
    if integration is None or not integration.is_enabled:
        raise AppError(
            "GitHub App installation has been revoked or removed.",
            code="INSTALLATION_REVOKED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    info = gh_client.get_repository_metadata(
        integration.external_account_id,
        str(meta.get("full_name", target.name)),
    )
    target.default_branch = info.default_branch
    meta["default_branch"] = info.default_branch
    meta["branches"] = list(info.branches)
    meta["latest_commit_sha"] = info.latest_commit_sha
    meta["latest_commit_message"] = info.latest_commit_message
    target.metadata_json = meta
    db.commit()
    return _to_target_response(target)


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_target(
    target_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    target = _get_org_target(db, tenant.organization.id, target_id)
    record_audit_event(
        db,
        action="target.deleted",
        resource_type="target",
        resource_id=target.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"name": target.name},
    )
    db.delete(target)
    db.commit()
