"""Hardened multi-agent workflow, SSE event stream, approval, fix, and verification routes."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from agents.orchestrator import VulFinderOrchestrator
from agents.provider import ModelProvider, get_model_provider
from agents.specialized import FixAgent, VerificationAgent
from agents.state import (
    AgentEvent,
    AgentEventType,
    ApprovalRequest,
    ProjectContext,
    RemediationPlan,
    ScanContext,
    ScannerResultState,
    SecurityFindingState,
    WorkflowState,
)
from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.common.errors import AppError
from backend.app.database.models import (
    Agent,
    AgentTask,
    Approval,
    AuditLog,
    Finding,
    Project,
    Remediation,
    Scan,
    Target,
    Verification,
)
from backend.app.database.session import get_db
from backend.app.scans.service import _parse_scan_config
from backend.app.targets.router import get_dns_resolver
from backend.app.targets.verification import authorize_dynamic_scan
from security_engine.network_guard import DnsResolver
from shared.enums import (
    ALLOWED_STATUS_TRANSITIONS,
    AgentTaskStatus,
    ApprovalDecision,
    FindingProvenance,
    FindingStatus,
    OrganizationRole,
    RemediationStatus,
    ScanPolicy,
    ScanStatus,
    Severity,
    TargetType,
    VerificationOutcome,
)

router = APIRouter(tags=["workflows", "remediations"])

ACTIVE_REMEDIATION_STATUSES = (
    RemediationStatus.PROPOSED.value,
    RemediationStatus.PENDING_APPROVAL.value,
    RemediationStatus.APPROVED.value,
)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    comment: str | None = Field(default=None, max_length=1000)


class VerifyRemediationRequest(BaseModel):
    """Requires a real completed post-fix Scan ID — no client self-attestation."""

    verification_scan_id: uuid.UUID
    regression_detected: bool = False
    evidence_summary: str = Field(
        default="Verified against completed post-fix scan results.",
        max_length=1000,
    )


def _event_resource_id(scan_id: uuid.UUID, event_id: str) -> str:
    return f"{scan_id}:{event_id}"


def _ensure_agent_record(db: Session, org_id: uuid.UUID, agent_name: str) -> Agent:
    existing = db.scalar(
        select(Agent).where(Agent.organization_id == org_id, Agent.name == agent_name)
    )
    if existing is not None:
        return existing
    try:
        with db.begin_nested():
            agent = Agent(
                organization_id=org_id,
                name=agent_name,
                agent_type="langgraph",
                version="0.1.0",
                is_enabled=True,
            )
            db.add(agent)
            db.flush()
            return agent
    except IntegrityError:
        existing = db.scalar(
            select(Agent).where(Agent.organization_id == org_id, Agent.name == agent_name)
        )
        assert existing is not None
        return existing


def _persist_agent_event(db: Session, event: AgentEvent) -> bool:
    """Persist structured agent event idempotently using scan-scoped resource_id."""
    scoped_id = _event_resource_id(event.scan_id, event.event_id)
    existing = db.scalar(
        select(AuditLog.id).where(
            AuditLog.organization_id == event.organization_id,
            AuditLog.resource_type == "agent_event",
            AuditLog.resource_id == scoped_id,
        )
    )
    if existing is not None:
        return False
    db.add(
        AuditLog(
            organization_id=event.organization_id,
            action=event.event_type.value,
            resource_type="agent_event",
            resource_id=scoped_id,
            metadata_json={
                "event_id": event.event_id,
                "scan_id": str(event.scan_id),
                "agent_name": event.agent_name,
                "message": event.message,
                "payload": event.payload,
            },
        )
    )
    return True


def _load_scan_events(db: Session, org_id: uuid.UUID, scan_id: uuid.UUID) -> list[dict[str, Any]]:
    prefix = f"{scan_id}:%"
    rows = db.scalars(
        select(AuditLog)
        .where(
            AuditLog.organization_id == org_id,
            AuditLog.resource_type == "agent_event",
            AuditLog.resource_id.like(prefix),
        )
        .order_by(AuditLog.created_at.asc())
    ).all()
    results: list[dict[str, Any]] = []
    for row in rows:
        meta = dict(row.metadata_json or {})
        results.append(
            {
                "event_id": meta.get("event_id") or row.resource_id,
                "event_type": row.action,
                "agent_name": meta.get("agent_name"),
                "message": meta.get("message"),
                "payload": meta.get("payload") or {},
                "created_at": row.created_at.isoformat(),
            }
        )
    return results


@router.post("/workflows/scans/{scan_id}/run")
def run_multi_agent_workflow(
    scan_id: uuid.UUID,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
    provider: ModelProvider = Depends(get_model_provider),
    dns_resolver: DnsResolver = Depends(get_dns_resolver),
) -> dict[str, Any]:
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == tenant.organization.id)
    )
    if scan is None:
        raise AppError("Scan not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    project = db.get(Project, scan.project_id)
    target = db.get(Target, scan.target_id)
    if project is None or target is None:
        raise AppError("Scan target or project missing.", code="NOT_FOUND", status_code=404)

    db_findings = db.scalars(
        select(Finding).where(
            Finding.organization_id == tenant.organization.id,
            Finding.scan_id == scan.id,
        )
    ).all()

    scan_meta = _parse_scan_config(scan)
    target_meta = dict(target.metadata_json or {})
    profile_raw = str(scan_meta.get("profile", ScanPolicy.PASSIVE_ONLY.value))

    # Enforce real dynamic authorization gate (expiration/revocation/scope/egress).
    if target.target_type in {TargetType.WEB_APP.value, TargetType.API.value}:
        try:
            policy = ScanPolicy(profile_raw)
        except ValueError:
            policy = ScanPolicy.PASSIVE_ONLY
        decision = authorize_dynamic_scan(
            target=target,
            requested_url=target.uri,
            requested_profile=policy,
            dns_resolver=dns_resolver,
        )
        scan_authorized = decision.authorized
        auth_reason = decision.reason_code
    else:
        revoked = target_meta.get("authorization_status") == "revoked"
        scan_authorized = not revoked
        auth_reason = "INSTALLATION_REVOKED" if revoked else "REPOSITORY_ACTIVE"

    scanner_states = [
        ScannerResultState(
            scanner_name=str(sr.get("scanner_name", "unknown")),
            scanner_version=str(sr.get("scanner_version", "unknown")),
            status=str(sr.get("status", "unknown")),
            finding_count=int(sr.get("finding_count", 0)),
            duration_ms=int(sr.get("duration_ms", 0)),
            error_message=sr.get("error_message"),
        )
        for sr in list(scan_meta.get("scanner_results") or [])
    ]
    finding_states = [
        SecurityFindingState(
            finding_id=f.id,
            scanner_name=f.tool_name or "unknown",
            rule_id=f.rule_id,
            title=f.title,
            category=str((f.evidence_json or {}).get("category", "security")),
            cwe_ref=(f.evidence_json or {}).get("cwe_ref"),
            cve_ref=(f.evidence_json or {}).get("cve_ref"),
            severity=Severity(f.severity),
            affected_file=f.file_path,
            line_number=f.line_start,
            affected_endpoint=(f.evidence_json or {}).get("affected_endpoint"),
            evidence=dict(f.evidence_json or {}),
            provenance=FindingProvenance(f.provenance),
            status=FindingStatus(f.status),
        )
        for f in db_findings
    ]

    initial = WorkflowState(
        project=ProjectContext(
            organization_id=tenant.organization.id,
            project_id=project.id,
            project_name=project.name,
            repository_url=target.uri if target.target_type == "repository" else None,
            default_branch=target.default_branch,
            metadata={"slug": project.slug},
        ),
        scan=ScanContext(
            scan_id=scan.id,
            target_id=target.id,
            target_uri=target.uri,
            target_type=target.target_type,
            profile=profile_raw,
            allowed_hosts=list(target_meta.get("allowed_hosts") or []),
            allowed_paths=list(target_meta.get("allowed_paths") or ["/"]),
            authorized=scan_authorized,
            authorization_reason=auth_reason,
            is_isolated_test_env=bool(scan_meta.get("is_isolated_test_env", False)),
        ),
        scanner_results=scanner_states,
        findings=finding_states,
    )

    orchestrator = VulFinderOrchestrator(provider=provider)
    result = orchestrator.run(initial)

    # Persist real AgentTask rows.
    for task in result.tasks:
        agent_row = _ensure_agent_record(db, tenant.organization.id, task.agent_name)
        db.add(
            AgentTask(
                id=task.task_id,
                organization_id=tenant.organization.id,
                scan_id=scan.id,
                agent_id=agent_row.id,
                status=AgentTaskStatus.COMPLETED.value
                if task.status == "completed"
                else AgentTaskStatus.FAILED.value,
                output_json={"attempt": task.attempt, "token_usage": task.token_usage},
                error_message=task.error_message,
                started_at=task.started_at,
                completed_at=task.completed_at,
            )
        )

    # Deduplicate Remediation rows: reuse existing active remediation per finding.
    solution_agent = _ensure_agent_record(db, tenant.organization.id, "solution_agent")
    persisted_remediations: list[dict[str, Any]] = []
    for plan in result.remediations:
        existing_rem = db.scalar(
            select(Remediation).where(
                Remediation.organization_id == tenant.organization.id,
                Remediation.finding_id == plan.finding_id,
                Remediation.status.in_(ACTIVE_REMEDIATION_STATUSES),
            )
        )
        if existing_rem is not None:
            rem_payload = plan.model_dump(mode="json")
            rem_payload["remediation_id"] = str(existing_rem.id)
            rem_payload["deduplicated"] = True
            persisted_remediations.append(rem_payload)
            continue

        new_rem = Remediation(
            id=plan.remediation_id,
            organization_id=tenant.organization.id,
            finding_id=plan.finding_id,
            proposed_by_agent_id=solution_agent.id,
            status=RemediationStatus.PENDING_APPROVAL.value,
            summary=plan.recommended_fix,
            patch_diff=plan.secure_code_example,
        )
        db.add(new_rem)
        rem_payload = plan.model_dump(mode="json")
        rem_payload["deduplicated"] = False
        persisted_remediations.append(rem_payload)

    for event in result.events:
        _persist_agent_event(db, event)

    db.commit()

    return {
        "scan_id": str(scan.id),
        "awaiting_approval": result.awaiting_approval,
        "recon": result.recon.model_dump(mode="json") if result.recon else None,
        "code_scan_notes": result.code_scan_notes,
        "dynamic_scan_notes": result.dynamic_scan_notes,
        "analyses": [a.model_dump(mode="json") for a in result.analyses],
        "remediations": persisted_remediations,
        "report": result.report.model_dump(mode="json") if result.report else None,
        "token_usage_total": result.token_usage_total,
        "errors": result.errors,
        "events_recorded": len(result.events),
    }


@router.get("/workflows/scans/{scan_id}/events")
def list_workflow_events(
    scan_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == tenant.organization.id)
    )
    if scan is None:
        raise AppError("Scan not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)
    return _load_scan_events(db, tenant.organization.id, scan_id)


@router.get("/workflows/scans/{scan_id}/events/stream")
def stream_workflow_events(
    scan_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.organization_id == tenant.organization.id)
    )
    if scan is None:
        raise AppError("Scan not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    events = _load_scan_events(db, tenant.organization.id, scan_id)

    def event_stream() -> Iterator[str]:
        for item in events:
            yield f"event: {item['event_type']}\ndata: {json.dumps(item)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@router.post("/remediations/{remediation_id}/approve")
def approve_remediation(
    remediation_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rem = db.scalar(
        select(Remediation).where(
            Remediation.id == remediation_id,
            Remediation.organization_id == tenant.organization.id,
        )
    )
    if rem is None:
        raise AppError(
            "Remediation not found.",
            code="NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if rem.status in {RemediationStatus.APPLIED.value, RemediationStatus.VERIFIED.value}:
        raise AppError(
            f"Cannot modify approvals for a remediation in status '{rem.status}'.",
            code="INVALID_REMEDIATION_STATE",
            status_code=status.HTTP_409_CONFLICT,
        )

    finding = db.get(Finding, rem.finding_id)
    if finding is None:
        raise AppError(
            "Finding not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )

    # Enforce explicit FindingStatus state machine before approving remediation.
    if payload.decision == ApprovalDecision.APPROVED.value:
        current_status = FindingStatus(finding.status)
        allowed = ALLOWED_STATUS_TRANSITIONS.get(current_status, frozenset())
        if (
            current_status != FindingStatus.HUMAN_APPROVED_REMEDIATION
            and FindingStatus.HUMAN_APPROVED_REMEDIATION not in allowed
        ):
            raise AppError(
                f"Finding must be confirmed before approving remediation "
                f"(current status: '{current_status.value}').",
                code="INVALID_STATUS_TRANSITION",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

    existing_approval = db.scalar(
        select(Approval).where(
            Approval.remediation_id == rem.id,
            Approval.approver_user_id == tenant.user.id,
        )
    )
    if existing_approval is not None:
        existing_approval.decision = payload.decision
        existing_approval.comment = payload.comment
        existing_approval.decided_at = datetime.now(UTC)
        approval = existing_approval
    else:
        approval = Approval(
            organization_id=tenant.organization.id,
            remediation_id=rem.id,
            approver_user_id=tenant.user.id,
            decision=payload.decision,
            comment=payload.comment,
        )
        db.add(approval)
        db.flush()

    rem.status = (
        RemediationStatus.APPROVED.value
        if payload.decision == ApprovalDecision.APPROVED.value
        else RemediationStatus.REJECTED.value
    )
    if payload.decision == ApprovalDecision.APPROVED.value:
        finding.status = FindingStatus.HUMAN_APPROVED_REMEDIATION.value

    record_audit_event(
        db,
        action=f"remediation.{payload.decision}",
        resource_type="remediation",
        resource_id=rem.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
    )
    db.commit()
    return {
        "remediation_id": str(rem.id),
        "approval_id": str(approval.id),
        "status": rem.status,
        "approved_by_user_id": str(tenant.user.id),
    }


@router.post("/remediations/{remediation_id}/apply")
def apply_approved_remediation(
    remediation_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rem = db.scalar(
        select(Remediation).where(
            Remediation.id == remediation_id,
            Remediation.organization_id == tenant.organization.id,
        )
    )
    if rem is None:
        raise AppError(
            "Remediation not found.",
            code="NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    if rem.status in {RemediationStatus.APPLIED.value, RemediationStatus.VERIFIED.value}:
        raise AppError(
            f"Remediation is already in status '{rem.status}' and cannot be re-applied.",
            code="ALREADY_APPLIED",
            status_code=status.HTTP_409_CONFLICT,
        )

    if rem.status != RemediationStatus.APPROVED.value:
        raise AppError(
            "Remediation must be in 'approved' state before applying a patch.",
            code="APPROVAL_REQUIRED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    approval = db.scalar(
        select(Approval)
        .where(
            Approval.remediation_id == rem.id,
            Approval.organization_id == tenant.organization.id,
            Approval.decision == ApprovalDecision.APPROVED.value,
        )
        .order_by(Approval.decided_at.desc())
    )
    if approval is None:
        raise AppError(
            "Human approval is required before applying a remediation patch.",
            code="APPROVAL_REQUIRED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    fix_agent = FixAgent()
    patch = fix_agent.run(
        remediation=RemediationPlan(
            remediation_id=rem.id,
            finding_id=rem.finding_id,
            beginner_explanation=rem.summary,
            technical_root_cause=rem.summary,
            potential_impact="See finding details.",
            recommended_fix=rem.summary,
            secure_code_example=rem.patch_diff,
            applied=False,
        ),
        approval=ApprovalRequest(
            approval_id=approval.id,
            remediation_id=rem.id,
            finding_id=rem.finding_id,
            status="approved",
            approved_by_user_id=approval.approver_user_id,
        ),
    )

    rem.status = RemediationStatus.APPLIED.value
    rem.patch_diff = patch.diff
    record_audit_event(
        db,
        action="patch_created",
        resource_type="remediation",
        resource_id=rem.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"branch_name": patch.branch_name, "proposal_only": patch.proposal_only},
    )
    db.commit()
    return patch.model_dump(mode="json")


@router.post("/remediations/{remediation_id}/verify")
def verify_remediation(
    remediation_id: uuid.UUID,
    payload: VerifyRemediationRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Verify remediation strictly against a completed post-fix deterministic scan."""
    rem = db.scalar(
        select(Remediation).where(
            Remediation.id == remediation_id,
            Remediation.organization_id == tenant.organization.id,
        )
    )
    if rem is None:
        raise AppError(
            "Remediation not found.",
            code="NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    finding = db.get(Finding, rem.finding_id)
    if finding is None:
        raise AppError("Finding not found.", code="NOT_FOUND", status_code=404)

    verification_scan = db.scalar(
        select(Scan).where(
            Scan.id == payload.verification_scan_id,
            Scan.organization_id == tenant.organization.id,
            Scan.target_id == finding.target_id,
        )
    )
    if verification_scan is None:
        raise AppError(
            "Verification scan not found for this organization and target.",
            code="VERIFICATION_SCAN_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    if verification_scan.status != ScanStatus.COMPLETED.value:
        raise AppError(
            "Verification scan must be completed before verifying remediation.",
            code="VERIFICATION_SCAN_NOT_COMPLETED",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    if finding.scan_id is not None and verification_scan.id == finding.scan_id:
        raise AppError(
            "Verification scan must be a separate post-fix scan, not the original finding scan.",
            code="INVALID_VERIFICATION_SCAN",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    # Deterministically check whether the original finding still exists in verification scan.
    scan_str = str(verification_scan.id)
    ev = dict(finding.evidence_json or {})
    still_detected_by_dedup = ev.get("last_seen_scan_id") == scan_str
    matching_new = 0
    if finding.fingerprint:
        other_rows = db.scalars(
            select(Finding).where(
                Finding.organization_id == tenant.organization.id,
                Finding.scan_id == verification_scan.id,
                Finding.fingerprint == finding.fingerprint,
            )
        ).all()
        matching_new = len(other_rows)
    post_fix_count = max(1 if still_detected_by_dedup else 0, matching_new)

    verifier = VerificationAgent()
    result = verifier.run(
        finding_id=finding.id,
        remediation_id=rem.id,
        pre_fix_count=1,
        rerun_check=lambda: (
            post_fix_count,
            payload.regression_detected,
            payload.evidence_summary,
        ),
    )

    verification_row = Verification(
        organization_id=tenant.organization.id,
        finding_id=finding.id,
        remediation_id=rem.id,
        verification_scan_id=verification_scan.id,
        verified_by_user_id=tenant.user.id,
        outcome=VerificationOutcome.VERIFIED_FIXED.value
        if result.outcome == "verified_fixed"
        else VerificationOutcome.STILL_VULNERABLE.value,
        evidence_json=result.model_dump(mode="json"),
    )
    db.add(verification_row)

    now_iso = datetime.now(UTC).isoformat()
    history = list(ev.get("history") or [])
    if result.outcome == "verified_fixed":
        finding.status = FindingStatus.VERIFIED_REMEDIATION.value
        rem.status = RemediationStatus.VERIFIED.value
        history.append(
            {
                "event": "verified_fixed",
                "verification_scan_id": scan_str,
                "at": now_iso,
            }
        )
    else:
        finding.status = FindingStatus.UNVERIFIED_SCAN_RESULT.value
        ev["reopened_count"] = int(ev.get("reopened_count", 0)) + 1
        history.append(
            {
                "event": "reopened_by_verification",
                "verification_scan_id": scan_str,
                "at": now_iso,
            }
        )
    ev["history"] = history[-50:]
    finding.evidence_json = ev

    # Persist deduplicated verification_completed event so it streams over SSE.
    origin_scan_id = finding.scan_id or verification_scan.id
    raw_eid = f"{origin_scan_id}|verification_completed|{rem.id}|{verification_scan.id}"
    event_id = hashlib.sha256(raw_eid.encode("utf-8")).hexdigest()[:32]
    _persist_agent_event(
        db,
        AgentEvent(
            event_id=event_id,
            event_type=AgentEventType.VERIFICATION_COMPLETED,
            organization_id=tenant.organization.id,
            scan_id=origin_scan_id,
            agent_name="verification_agent",
            message=f"Verification completed: {result.outcome}.",
            payload={
                "finding_id": str(finding.id),
                "remediation_id": str(rem.id),
                "verification_scan_id": scan_str,
                "outcome": result.outcome,
                "reopened": result.reopened,
            },
        ),
    )

    record_audit_event(
        db,
        action="verification_completed",
        resource_type="remediation",
        resource_id=rem.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={
            "outcome": result.outcome,
            "reopened": result.reopened,
            "verification_scan_id": scan_str,
        },
    )
    db.commit()
    return result.model_dump(mode="json")
