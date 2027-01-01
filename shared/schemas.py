"""Shared Pydantic contract models exchanged between engine, agents, workers, and backend."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from shared.enums import FindingProvenance, FindingStatus, Severity


class FindingEvidenceRef(BaseModel):
    """Pointer to immutable evidence backing a scan result or AI hypothesis."""

    source: str
    location: str
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    excerpt_hash: str | None = None


class FindingContract(BaseModel):
    """Canonical finding contract enforcing explicit provenance and lifecycle separation."""

    id: UUID = Field(default_factory=uuid4)
    title: str = Field(min_length=1, max_length=255)
    severity: Severity
    provenance: FindingProvenance
    status: FindingStatus
    tool_name: str | None = None
    tool_version: str | None = None
    rule_id: str | None = None
    evidence: list[FindingEvidenceRef] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
