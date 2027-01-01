"""Findings query and human review (confirmation / false-positive dismissal) endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.common.errors import AppError
from backend.app.database.models import Finding
from backend.app.database.session import get_db
from backend.app.findings.schemas import FindingResponse, ReviewFindingRequest
from shared.enums import ALLOWED_STATUS_TRANSITIONS, FindingStatus, OrganizationRole

router = APIRouter(prefix="/findings", tags=["findings"])


def _to_response(finding: Finding) -> FindingResponse:
    ev = dict(finding.evidence_json or {})
    return FindingResponse(
        id=finding.id,
        organization_id=finding.organization_id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        scan_id=finding.scan_id,
        scanner_name=finding.tool_name,
        scanner_version=finding.tool_version,
        rule_id=finding.rule_id,
        title=finding.title,
        category=ev.get("category"),
        cwe_ref=ev.get("cwe_ref"),
        cve_ref=ev.get("cve_ref"),
        severity=finding.severity,
        cvss_score=ev.get("cvss_score"),
        confidence=ev.get("confidence"),
        affected_file=finding.file_path,
        line_number=finding.line_start,
        affected_endpoint=ev.get("affected_endpoint"),
        remediation_ref=ev.get("remediation_ref") or finding.description,
        fingerprint=finding.fingerprint,
        correlation_group_id=ev.get("correlation_group_id"),
        provenance=finding.provenance,
        status=finding.status,
        seen_count=int(ev.get("seen_count", 1)),
        reopened_count=int(ev.get("reopened_count", 0)),
        evidence_json=ev,
        first_detected_at=ev.get("first_detected_at"),
        created_at=finding.created_at,
        updated_at=finding.updated_at,
    )


@router.get("", response_model=list[FindingResponse])
def list_findings(
    scan_id: uuid.UUID | None = Query(default=None),
    project_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    scanner_name: str | None = Query(default=None),
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[FindingResponse]:
    stmt = select(Finding).where(Finding.organization_id == tenant.organization.id)
    if scan_id is not None:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if project_id is not None:
        stmt = stmt.where(Finding.project_id == project_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity.lower())
    if finding_status is not None:
        stmt = stmt.where(Finding.status == finding_status.lower())
    if scanner_name is not None:
        stmt = stmt.where(Finding.tool_name == scanner_name.lower())
    items = db.scalars(stmt.order_by(Finding.created_at.desc())).all()
    return [_to_response(item) for item in items]


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> FindingResponse:
    finding = db.scalar(
        select(Finding).where(
            Finding.id == finding_id,
            Finding.organization_id == tenant.organization.id,
        )
    )
    if finding is None:
        raise AppError(
            "Finding not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )
    return _to_response(finding)


@router.patch("/{finding_id}/review", response_model=FindingResponse)
def review_finding(
    finding_id: uuid.UUID,
    payload: ReviewFindingRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> FindingResponse:
    finding = db.scalar(
        select(Finding).where(
            Finding.id == finding_id,
            Finding.organization_id == tenant.organization.id,
        )
    )
    if finding is None:
        raise AppError(
            "Finding not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )

    current = FindingStatus(finding.status)
    allowed = ALLOWED_STATUS_TRANSITIONS.get(current, frozenset())
    if payload.status != current and payload.status not in allowed:
        raise AppError(
            f"Transition from '{current.value}' to '{payload.status.value}' is not allowed.",
            code="INVALID_STATUS_TRANSITION",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    finding.status = payload.status.value
    if payload.status == FindingStatus.CONFIRMED:
        finding.confirmed_by_user_id = tenant.user.id

    ev = dict(finding.evidence_json or {})
    history = list(ev.get("history") or [])
    history.append(
        {
            "event": f"reviewed:{payload.status.value}",
            "actor_user_id": str(tenant.user.id),
            "note": payload.note,
            "at": datetime.now(UTC).isoformat(),
        }
    )
    ev["history"] = history[-50:]
    finding.evidence_json = ev

    record_audit_event(
        db,
        action="finding.reviewed",
        resource_type="finding",
        resource_id=finding.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"previous_status": current.value, "new_status": payload.status.value},
    )
    db.commit()
    return _to_response(finding)
