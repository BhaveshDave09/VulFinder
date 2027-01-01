"""Pydantic schemas for target registration, scope, verification, and scan auth gate."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from shared.enums import ScanPolicy, TargetType, TargetVerificationMethod


class RegisterWebsiteTargetRequest(BaseModel):
    project_id: uuid.UUID
    name: str = Field(min_length=2, max_length=160)
    url: str = Field(min_length=8, max_length=512)
    target_type: TargetType = TargetType.WEB_APP
    verification_method: TargetVerificationMethod = TargetVerificationMethod.DNS_TXT
    allowed_hosts: list[str] = Field(default_factory=list, max_length=50)
    allowed_paths: list[str] = Field(default_factory=lambda: ["/"], max_length=50)
    scan_policy: ScanPolicy = ScanPolicy.PASSIVE_ONLY
    authorized_days: int | None = Field(default=None, ge=1, le=365)


class UpdateTargetScopeRequest(BaseModel):
    allowed_hosts: list[str] | None = Field(default=None, max_length=50)
    allowed_paths: list[str] | None = Field(default=None, max_length=50)
    scan_policy: ScanPolicy | None = None
    authorized_until: datetime | None = None


class AuthorizeScanRequest(BaseModel):
    requested_url: str = Field(min_length=8, max_length=512)
    requested_profile: ScanPolicy = ScanPolicy.PASSIVE_ONLY


class AuthorizeScanResponse(BaseModel):
    authorized: bool
    reason_code: str
    message: str
    resolved_ips: list[str] = Field(default_factory=list)


class VerifyTargetResponse(BaseModel):
    target_id: uuid.UUID
    verified: bool
    verification_status: str
    detail: str
    resolved_ips: list[str] = Field(default_factory=list)


class TargetResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    project_id: uuid.UUID
    name: str
    target_type: str
    uri: str
    default_branch: str | None
    verification_status: str | None = None
    verification_method: str | None = None
    verification_instructions: dict[str, str] | None = None
    allowed_hosts: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    scan_policy: str | None = None
    authorized_until: str | None = None
    metadata_summary: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
