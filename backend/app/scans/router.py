"""Scan creation, status, progress, and cancellation API endpoints."""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.common.errors import AppError
from backend.app.database.models import Integration, Project, Scan, Target
from backend.app.database.session import get_db
from backend.app.scans.schemas import CreateScanRequest, ScanResponse
from backend.app.scans.service import _parse_scan_config
from backend.app.targets.router import get_dns_resolver
from backend.app.targets.verification import authorize_dynamic_scan
from security_engine.network_guard import DnsResolver
from security_engine.orchestrator import DYNAMIC_SCANNERS, STATIC_SCANNERS
from shared.enums import OrganizationRole, ScanStatus, TargetType
from workers.queue import ScanJobMessage, ScanQueue, get_scan_queue

router = APIRouter(prefix="/scans", tags=["scans"])

ALLOWED_SCANNERS = frozenset({*STATIC_SCANNERS, *DYNAMIC_SCANNERS})


def _to_scan_response(scan: Scan) -> ScanResponse:
    meta = _parse_scan_config(scan)
    return ScanResponse(
        id=scan.id,
        organization_id=scan.organization_id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        status=scan.status,
        commit_sha=scan.commit_sha,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        error_summary=meta.get("error"),
        progress_percent=int(meta.get("progress", 0)),
        scanner_results=list(meta.get("scanner_results") or []),
        correlation_summary=dict(meta.get("correlation_summary") or {}),
        created_at=scan.created_at,
        updated_at=scan.updated_at,
    )


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: CreateScanRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    queue: ScanQueue = Depends(get_scan_queue),
    dns_resolver: DnsResolver = Depends(get_dns_resolver),
) -> ScanResponse:
    unknown = [s for s in payload.scanners if s not in ALLOWED_SCANNERS]
    if unknown:
        raise AppError(
            f"Unsupported scanner(s): {', '.join(unknown)}.",
            code="UNSUPPORTED_SCANNER",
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

    target = db.scalar(
        select(Target).where(
            Target.id == payload.target_id,
            Target.organization_id == tenant.organization.id,
            Target.project_id == project.id,
        )
    )
    if target is None:
        raise AppError("Target not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    # Reject revoked GitHub App installations before queuing static scans.
    target_meta = dict(target.metadata_json or {})
    if target.target_type == TargetType.REPOSITORY.value:
        if target_meta.get("authorization_status") == "revoked":
            raise AppError(
                "Repository integration has been revoked.",
                code="INSTALLATION_REVOKED",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        int_id = target_meta.get("integration_id")
        if int_id:
            integration = db.get(Integration, uuid.UUID(str(int_id)))
            if integration is None or not integration.is_enabled:
                raise AppError(
                    "Repository integration has been revoked.",
                    code="INSTALLATION_REVOKED",
                    status_code=status.HTTP_403_FORBIDDEN,
                )

    # Mandatory pre-scan authorization gate for ANY dynamic scanner.
    if any(s in DYNAMIC_SCANNERS for s in payload.scanners):
        decision = authorize_dynamic_scan(
            target=target,
            requested_url=target.uri,
            requested_profile=payload.profile,
            dns_resolver=dns_resolver,
        )
        if not decision.authorized:
            raise AppError(
                decision.message,
                code=decision.reason_code,
                status_code=status.HTTP_403_FORBIDDEN,
            )

    scan_meta = {
        "scanners": payload.scanners,
        "profile": payload.profile.value,
        "timeout_seconds": payload.timeout_seconds,
        "max_requests": payload.max_requests,
        "rate_limit_rps": payload.rate_limit_rps,
        "allow_active_scan": payload.allow_active_scan,
        "is_isolated_test_env": payload.is_isolated_test_env,
        "progress": 0,
    }
    scan = Scan(
        organization_id=tenant.organization.id,
        project_id=project.id,
        target_id=target.id,
        triggered_by_user_id=tenant.user.id,
        status=ScanStatus.QUEUED.value,
        commit_sha=target_meta.get("latest_commit_sha"),
        error_summary=json.dumps(scan_meta),
    )
    db.add(scan)
    db.flush()

    idem_key = payload.idempotency_key or str(scan.id)
    queue.enqueue(
        ScanJobMessage(
            scan_id=scan.id,
            organization_id=tenant.organization.id,
            idempotency_key=idem_key,
            max_retries=payload.max_retries,
        )
    )
    record_audit_event(
        db,
        action="scan.queued",
        resource_type="scan",
        resource_id=scan.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"scanners": payload.scanners, "target_id": str(target.id)},
    )
    db.commit()
    return _to_scan_response(scan)


@router.get("", response_model=list[ScanResponse])
def list_scans(
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[ScanResponse]:
    scans = db.scalars(
        select(Scan)
        .where(Scan.organization_id == tenant.organization.id)
        .order_by(Scan.created_at.desc())
    ).all()
    return [_to_scan_response(scan) for scan in scans]


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> ScanResponse:
    scan = db.scalar(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.organization_id == tenant.organization.id,
        )
    )
    if scan is None:
        raise AppError("Scan not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)
    return _to_scan_response(scan)


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
def cancel_scan(
    scan_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    queue: ScanQueue = Depends(get_scan_queue),
) -> ScanResponse:
    scan = db.scalar(
        select(Scan).where(
            Scan.id == scan_id,
            Scan.organization_id == tenant.organization.id,
        )
    )
    if scan is None:
        raise AppError("Scan not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    queue.request_cancel(scan.id)
    if scan.status in {ScanStatus.QUEUED.value, ScanStatus.RUNNING.value}:
        scan.status = ScanStatus.CANCELLED.value
    record_audit_event(
        db,
        action="scan.cancel_requested",
        resource_type="scan",
        resource_id=scan.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return _to_scan_response(scan)
