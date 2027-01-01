"""Pydantic schemas for GitHub App integrations (never expose secrets or tokens)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class GitHubInstallUrlResponse(BaseModel):
    install_url: str
    state: str
    configured: bool
    minimal_permissions: dict[str, str]


class GitHubCallbackRequest(BaseModel):
    installation_id: str = Field(min_length=1, max_length=64)
    state: str = Field(min_length=16, max_length=1024)
    display_name: str | None = Field(default=None, max_length=160)


class IntegrationResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    provider: str
    external_account_id: str
    display_name: str
    is_enabled: bool
    status: str
    permissions: dict[str, str]
    webhook_registered: bool
    config_summary: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class GitHubRepositoryResponse(BaseModel):
    external_id: str
    full_name: str
    name: str
    owner_login: str
    html_url: str
    private: bool
    default_branch: str
    latest_commit_sha: str | None = None
    latest_commit_message: str | None = None
    branches: list[str] = Field(default_factory=list)


class SelectRepositoriesRequest(BaseModel):
    project_id: uuid.UUID
    repository_full_names: list[str] = Field(min_length=1, max_length=50)


class SelectedTargetSummary(BaseModel):
    target_id: uuid.UUID
    project_id: uuid.UUID
    name: str
    uri: str
    default_branch: str | None
    latest_commit_sha: str | None


class WebhookRegisterResponse(BaseModel):
    integration_id: uuid.UUID
    webhook_url: str
    webhook_registered: bool
    events: list[str]
    signature_header: str
