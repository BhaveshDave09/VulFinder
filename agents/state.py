"""Typed Pydantic shared state models and structured agent events for LangGraph."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

from shared.enums import FindingProvenance, FindingStatus, Severity


class AgentEventType(StrEnum):
    AGENT_STARTED = "agent_started"
    AGENT_PROGRESS = "agent_progress"
    AGENT_COMPLETED = "agent_completed"
    AGENT_FAILED = "agent_failed"
    FINDING_DETECTED = "finding_detected"
    FINDING_CONFIRMED = "finding_confirmed"
    REMEDIATION_GENERATED = "remediation_generated"
    APPROVAL_REQUIRED = "approval_required"
    PATCH_CREATED = "patch_created"
    VERIFICATION_COMPLETED = "verification_completed"


class AgentEvent(BaseModel):
    """Structured persisted agent event streamed over SSE."""

    event_id: str
    event_type: AgentEventType
    organization_id: uuid.UUID
    scan_id: uuid.UUID
    agent_name: str
    message: str
    payload: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ProjectContext(BaseModel):
    organization_id: uuid.UUID
    project_id: uuid.UUID
    project_name: str
    repository_url: str | None = None
    default_branch: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScanContext(BaseModel):
    scan_id: uuid.UUID
    target_id: uuid.UUID
    target_uri: str
    target_type: str
    profile: str = "passive_only"
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    authorized: bool = False
    authorization_reason: str = "unchecked"
    is_isolated_test_env: bool = False


class AgentTaskRecord(BaseModel):
    task_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    agent_name: str
    status: Literal["queued", "running", "completed", "failed", "skipped"] = "queued"
    attempt: int = Field(default=1, ge=1)
    error_message: str | None = None
    token_usage: dict[str, int] = Field(default_factory=dict)
    started_at: datetime | None = None
    completed_at: datetime | None = None


class ScannerResultState(BaseModel):
    scanner_name: str
    scanner_version: str = "unknown"
    status: str
    finding_count: int = 0
    duration_ms: int = 0
    error_message: str | None = None


class SecurityFindingState(BaseModel):
    finding_id: uuid.UUID
    scanner_name: str
    rule_id: str | None = None
    title: str
    category: str
    cwe_ref: str | None = None
    cve_ref: str | None = None
    severity: Severity
    affected_file: str | None = None
    line_number: int | None = None
    affected_endpoint: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    provenance: FindingProvenance = FindingProvenance.DETERMINISTIC_SCAN
    status: FindingStatus = FindingStatus.UNVERIFIED_SCAN_RESULT


class ReconOutput(BaseModel):
    tech_stack: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    routes_or_apis: list[str] = Field(default_factory=list)
    security_sensitive_components: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    """Structured triage assessment for a single deterministic finding.

    Note: `qualitative_assessment` is a qualitative triage signal only and must
    NEVER be presented as a scientifically calibrated probability.
    """

    finding_id: uuid.UUID
    classification: Literal[
        "confirmed_deterministic",
        "likely_true_positive_unverified",
        "likely_false_positive",
        "needs_manual_review",
    ]
    qualitative_assessment: Literal["low", "medium", "high"]
    assessment_disclaimer: str = "Qualitative LLM triage signal only; not a calibrated probability."
    root_cause: str
    priority_rank: int = Field(ge=1, le=5)
    related_finding_ids: list[uuid.UUID] = Field(default_factory=list)
    rationale: str


class RemediationPlan(BaseModel):
    """Proposed remediation guidance — explicitly never claims fix is applied."""

    remediation_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    finding_id: uuid.UUID
    beginner_explanation: str
    technical_root_cause: str
    potential_impact: str
    recommended_fix: str
    secure_code_example: str | None = None
    references: list[str] = Field(default_factory=list)
    applied: bool = False


class ApprovalRequest(BaseModel):
    approval_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    remediation_id: uuid.UUID
    finding_id: uuid.UUID
    status: Literal["pending", "approved", "rejected"] = "pending"
    approved_by_user_id: uuid.UUID | None = None
    note: str | None = None


class PatchArtifact(BaseModel):
    remediation_id: uuid.UUID
    branch_name: str
    diff: str
    modified_files: list[str] = Field(default_factory=list)
    tests_executed: bool = False
    tests_passed: bool | None = None
    scanners_rerun: list[str] = Field(default_factory=list)
    pull_request_url: str | None = None
    proposal_only: bool = False


class AttackSimulationPlan(BaseModel):
    authorized_endpoints: list[str] = Field(default_factory=list)
    recommended_profile: Literal["passive_only", "standard_dast", "authenticated_dast"] = (
        "passive_only"
    )
    notes: list[str] = Field(default_factory=list)


class VerificationResult(BaseModel):
    finding_id: uuid.UUID
    remediation_id: uuid.UUID | None = None
    outcome: Literal["verified_fixed", "still_vulnerable", "inconclusive"]
    deterministic_check_rerun: bool
    pre_fix_count: int = 0
    post_fix_count: int = 0
    regression_detected: bool = False
    evidence_summary: str
    reopened: bool = False


class SecurityReportSummary(BaseModel):
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    confirmed_count: int = 0
    unverified_count: int = 0
    affected_components: list[str] = Field(default_factory=list)
    remediation_recommendations: list[str] = Field(default_factory=list)
    scan_limitations: list[str] = Field(default_factory=list)
    agent_execution_summary: list[dict[str, Any]] = Field(default_factory=list)
    code_scan_notes: list[str] = Field(default_factory=list)
    dynamic_scan_notes: list[str] = Field(default_factory=list)
    evidence_digests: list[str] = Field(default_factory=list)


class WorkflowState(BaseModel):
    """Root typed Pydantic state passed through the LangGraph orchestrator."""

    project: ProjectContext
    scan: ScanContext
    tasks: list[AgentTaskRecord] = Field(default_factory=list)
    scanner_results: list[ScannerResultState] = Field(default_factory=list)
    findings: list[SecurityFindingState] = Field(default_factory=list)
    recon: ReconOutput | None = None
    code_scan_notes: list[str] = Field(default_factory=list)
    dynamic_scan_notes: list[str] = Field(default_factory=list)
    analyses: list[AnalysisResult] = Field(default_factory=list)
    remediations: list[RemediationPlan] = Field(default_factory=list)
    approvals: list[ApprovalRequest] = Field(default_factory=list)
    patches: list[PatchArtifact] = Field(default_factory=list)
    verifications: list[VerificationResult] = Field(default_factory=list)
    report: SecurityReportSummary | None = None
    events: list[AgentEvent] = Field(default_factory=list)
    token_usage_total: dict[str, int] = Field(default_factory=dict)
    awaiting_approval: bool = False
    errors: list[str] = Field(default_factory=list)
