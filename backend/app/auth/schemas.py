"""Pydantic schemas for authentication, session state, and user profile APIs."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from shared.enums import OrganizationRole


def _validate_strong_password(value: str) -> str:
    if len(value) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if len(value) > 128:
        raise ValueError("Password must be at most 128 characters long.")
    return value


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password(cls, value: str) -> str:
        return _validate_strong_password(value)


class VerifyEmailRequest(BaseModel):
    token: str = Field(min_length=16, max_length=256)


class UpdateProfileRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=160)


class MembershipSummary(BaseModel):
    membership_id: uuid.UUID
    organization_id: uuid.UUID
    organization_name: str
    organization_slug: str
    role: OrganizationRole


class UserPublic(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    email_verified: bool
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class AuthSessionResponse(BaseModel):
    user: UserPublic
    active_organization_id: uuid.UUID | None = None
    memberships: list[MembershipSummary] = Field(default_factory=list)
    csrf_token: str
    session_expires_at: datetime


class MessageResponse(BaseModel):
    message: str
    dev_token: str | None = None
