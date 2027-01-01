"""Pydantic schemas for normalized deterministic findings and human review."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from shared.enums import FindingStatus


class ReviewFindingRequest(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=1000)


class FindingResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    target_id: uuid.UUID
    scan_id: uuid.UUID | None
    scanner_name: str | None
    scanner_version: str | None
    rule_id: str | None
    title: str
    category: str | None
    cwe_ref: str | None
    cve_ref: str | None
    severity: str
    cvss_score: float | None
    confidence: float | None
    affected_file: str | None
    line_number: int | None
    affected_endpoint: str | None
    remediation_ref: str | None
    fingerprint: str | None
    correlation_group_id: str | None
    provenance: str
    status: str
    seen_count: int
    reopened_count: int
    evidence_json: dict[str, Any]
    first_detected_at: str | None
    created_at: datetime
    updated_at: datetime
