"""Unified deterministic finding schema and scanner execution metadata."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from shared.enums import FindingProvenance, FindingStatus, Severity

ScannerName = Literal["semgrep", "gitleaks", "trivy", "osv-scanner", "owasp-zap"]
ScannerExecutionStatus = Literal[
    "completed",
    "failed",
    "timed_out",
    "cancelled",
    "tool_not_installed",
]


class UnifiedFinding(BaseModel):
    """Canonical finding contract emitted by EVERY deterministic scanner adapter."""

    finding_id: uuid.UUID = Field(default_factory=uuid.uuid4)
    organization_id: uuid.UUID
    project_id: uuid.UUID
    scan_id: uuid.UUID
    scanner_name: str
    scanner_version: str = "unknown"
    rule_id: str | None = None
    title: str = Field(min_length=1, max_length=255)
    category: str = Field(min_length=1, max_length=120)
    cwe_ref: str | None = None
    cve_ref: str | None = None
    severity: Severity = Severity.MEDIUM
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    affected_file: str | None = None
    line_number: int | None = Field(default=None, ge=1)
    affected_endpoint: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_ref: str | None = None
    first_detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    provenance: FindingProvenance = FindingProvenance.DETERMINISTIC_SCAN
    status: FindingStatus = FindingStatus.UNVERIFIED_SCAN_RESULT


class ScannerJob(BaseModel):
    """Validated scan job handed to an isolated scanner adapter."""

    scan_id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    target_id: uuid.UUID
    target_uri: str
    target_type: str
    scanners: list[str]
    profile: str = "passive_only"
    timeout_seconds: int = Field(default=300, ge=5, le=3600)
    max_requests: int = Field(default=200, ge=1, le=10000)
    rate_limit_rps: int = Field(default=5, ge=1, le=50)
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"])
    allow_active_scan: bool = False
    is_isolated_test_env: bool = False


class ScannerExecutionResult(BaseModel):
    """Structured outcome for a single scanner execution including audit metadata."""

    scanner_name: str
    scanner_version: str = "unknown"
    status: ScannerExecutionStatus
    duration_ms: int = Field(ge=0)
    exit_code: int | None = None
    findings: list[UnifiedFinding] = Field(default_factory=list)
    raw_output_sha256: str | None = None
    raw_output_size_bytes: int = 0
    raw_output_excerpt: str | None = None
    error_message: str | None = None


def digest_raw_output(raw_bytes: bytes, *, max_excerpt_bytes: int = 65536) -> tuple[str, int, str]:
    """Return SHA-256 digest, total byte length, and bounded UTF-8 audit excerpt."""
    digest = hashlib.sha256(raw_bytes).hexdigest()
    size = len(raw_bytes)
    excerpt = raw_bytes[:max_excerpt_bytes].decode("utf-8", errors="replace")
    return digest, size, excerpt
