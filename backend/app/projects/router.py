"""Tenant-isolated project endpoints demonstrating strict RBAC & org scoping."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import TenantContext, get_tenant_context, require_roles
from backend.app.auth.security import slugify
from backend.app.common.errors import AppError
from backend.app.database.models import Project
from backend.app.database.session import get_db
from backend.app.projects.schemas import CreateProjectRequest, ProjectResponse
from shared.enums import OrganizationRole

router = APIRouter(prefix="/projects", tags=["projects"])


def _unique_project_slug(db: Session, org_id: uuid.UUID, name: str) -> str:
    base = slugify(name)
    slug = base
    suffix = 1
    while (
        db.scalar(select(Project.id).where(Project.organization_id == org_id, Project.slug == slug))
        is not None
    ):
        suffix += 1
        slug = f"{base[:90]}-{suffix}"
    return slug


def _to_response(project: Project) -> ProjectResponse:
    return ProjectResponse(
        id=project.id,
        organization_id=project.organization_id,
        name=project.name,
        slug=project.slug,
        description=project.description,
        is_archived=project.is_archived,
        created_at=project.created_at,
        updated_at=project.updated_at,
    )


@router.get("", response_model=list[ProjectResponse])
def list_projects(
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> list[ProjectResponse]:
    projects = db.scalars(
        select(Project)
        .where(Project.organization_id == tenant.organization.id)
        .order_by(Project.created_at.desc())
    ).all()
    return [_to_response(project) for project in projects]


@router.post("", response_model=ProjectResponse, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: CreateProjectRequest,
    request: Request,
    tenant: TenantContext = Depends(
        require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN, OrganizationRole.DEVELOPER)
    ),
    db: Session = Depends(get_db),
) -> ProjectResponse:
    project = Project(
        organization_id=tenant.organization.id,
        name=payload.name.strip(),
        slug=_unique_project_slug(db, tenant.organization.id, payload.name),
        description=payload.description.strip() if payload.description else None,
        created_by_user_id=tenant.user.id,
    )
    db.add(project)
    db.flush()
    record_audit_event(
        db,
        action="project.created",
        resource_type="project",
        resource_id=project.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"name": project.name},
    )
    db.commit()
    return _to_response(project)


@router.get("/{project_id}", response_model=ProjectResponse)
def get_project(
    project_id: uuid.UUID,
    tenant: TenantContext = Depends(get_tenant_context),
    db: Session = Depends(get_db),
) -> ProjectResponse:
    project = db.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.organization_id == tenant.organization.id,
        )
    )
    if project is None:
        raise AppError(
            "Project not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )
    return _to_response(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(
    project_id: uuid.UUID,
    request: Request,
    tenant: TenantContext = Depends(require_roles(OrganizationRole.OWNER, OrganizationRole.ADMIN)),
    db: Session = Depends(get_db),
) -> None:
    project = db.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.organization_id == tenant.organization.id,
        )
    )
    if project is None:
        raise AppError(
            "Project not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND
        )

    record_audit_event(
        db,
        action="project.deleted",
        resource_type="project",
        resource_id=project.id,
        organization_id=tenant.organization.id,
        actor_user_id=tenant.user.id,
        request=request,
        metadata={"name": project.name},
    )
    db.delete(project)
    db.commit()
