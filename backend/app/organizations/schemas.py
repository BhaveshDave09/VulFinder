"""Pydantic schemas for organizations, memberships, and audit logs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, EmailStr, Field

from shared.enums import OrganizationRole


class CreateOrganizationRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=1000)


class UpdateOrganizationRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    settings_json: dict[str, Any] | None = None


class OrganizationResponse(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    settings_json: dict[str, Any]
    role: OrganizationRole
    created_at: datetime
    updated_at: datetime


class AddMemberRequest(BaseModel):
    email: EmailStr
    role: OrganizationRole = OrganizationRole.DEVELOPER


class UpdateMemberRoleRequest(BaseModel):
    role: OrganizationRole


class MemberResponse(BaseModel):
    membership_id: uuid.UUID
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role: OrganizationRole
    created_at: datetime


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    action: str
    resource_type: str
    resource_id: str | None
    actor_user_id: uuid.UUID | None
    metadata_json: dict[str, Any]
    created_at: datetime
