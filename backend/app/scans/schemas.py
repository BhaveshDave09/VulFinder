"""Pydantic schemas for scan creation, progress, results, and cancellation."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from shared.enums import ScanPolicy


class CreateScanRequest(BaseModel):
    project_id: uuid.UUID
    target_id: uuid.UUID
    scanners: list[str] = Field(min_length=1, max_length=10)
    profile: ScanPolicy = ScanPolicy.PASSIVE_ONLY
    timeout_seconds: int = Field(default=300, ge=5, le=3600)
    max_requests: int = Field(default=200, ge=1, le=10000)
    rate_limit_rps: int = Field(default=5, ge=1, le=50)
    max_retries: int = Field(default=2, ge=0, le=5)
    allow_active_scan: bool = False
    is_isolated_test_env: bool = False
    idempotency_key: str | None = Field(default=None, max_length=128)


class ScanResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    target_id: uuid.UUID
    status: str
    commit_sha: str | None
    started_at: datetime | None
    completed_at: datetime | None
    error_summary: str | None
    progress_percent: int = 0
    scanner_results: list[dict[str, Any]] = Field(default_factory=list)
    correlation_summary: dict[str, int] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
