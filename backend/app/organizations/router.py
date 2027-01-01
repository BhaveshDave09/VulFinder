"""Multi-tenant organization management, member RBAC, and audit log routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.auth.audit import record_audit_event
from backend.app.auth.dependencies import (
    AuthContext,
    get_auth_context,
    resolve_tenant_context,
)
from backend.app.auth.security import normalize_email, slugify
from backend.app.common.errors import AppError
from backend.app.database.models import (
    AuditLog,
    Organization,
    OrganizationMembership,
    User,
)
from backend.app.database.session import get_db
from backend.app.organizations.schemas import (
    AddMemberRequest,
    AuditLogResponse,
    CreateOrganizationRequest,
    MemberResponse,
    OrganizationResponse,
    UpdateMemberRoleRequest,
    UpdateOrganizationRequest,
)
from shared.enums import OrganizationRole

router = APIRouter(prefix="/organizations", tags=["organizations"])


def _unique_org_slug(db: Session, name: str) -> str:
    base = slugify(name)
    slug = base
    suffix = 1
    while db.scalar(select(Organization.id).where(Organization.slug == slug)) is not None:
        suffix += 1
        slug = f"{base[:90]}-{suffix}"
    return slug


def _to_org_response(org: Organization, role: OrganizationRole) -> OrganizationResponse:
    return OrganizationResponse(
        id=org.id,
        name=org.name,
        slug=org.slug,
        description=org.description,
        settings_json=org.settings_json,
        role=role,
        created_at=org.created_at,
        updated_at=org.updated_at,
    )


def _owner_count(db: Session, org_id: uuid.UUID) -> int:
    count = db.scalar(
        select(func.count(OrganizationMembership.id)).where(
            OrganizationMembership.organization_id == org_id,
            OrganizationMembership.role == OrganizationRole.OWNER.value,
        )
    )
    return int(count or 0)


@router.get("", response_model=list[OrganizationResponse])
def list_organizations(
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[OrganizationResponse]:
    rows = db.execute(
        select(Organization, OrganizationMembership)
        .join(OrganizationMembership, OrganizationMembership.organization_id == Organization.id)
        .where(
            OrganizationMembership.user_id == auth.user.id,
            Organization.is_active.is_(True),
        )
        .order_by(Organization.name.asc())
    ).all()
    return [_to_org_response(org, OrganizationRole(membership.role)) for org, membership in rows]


@router.post("", response_model=OrganizationResponse, status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: CreateOrganizationRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    org = Organization(
        name=payload.name.strip(),
        slug=_unique_org_slug(db, payload.name),
        description=payload.description.strip() if payload.description else None,
        settings_json={},
    )
    db.add(org)
    db.flush()

    membership = OrganizationMembership(
        organization_id=org.id,
        user_id=auth.user.id,
        role=OrganizationRole.OWNER.value,
        invited_by_user_id=auth.user.id,
    )
    db.add(membership)
    auth.session.active_organization_id = org.id
    record_audit_event(
        db,
        action="org.created",
        resource_type="organization",
        resource_id=org.id,
        organization_id=org.id,
        actor_user_id=auth.user.id,
        request=request,
        metadata={"name": org.name},
    )
    db.commit()
    return _to_org_response(org, OrganizationRole.OWNER)


@router.get("/{org_id}", response_model=OrganizationResponse)
def get_organization(
    org_id: uuid.UUID,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    tenant = resolve_tenant_context(db, auth, org_id)
    return _to_org_response(tenant.organization, tenant.role)


@router.patch("/{org_id}", response_model=OrganizationResponse)
def update_organization(
    org_id: uuid.UUID,
    payload: UpdateOrganizationRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    tenant = resolve_tenant_context(db, auth, org_id)
    if tenant.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise AppError(
            "Only owners and admins can update organization settings.",
            code="FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if payload.name is not None:
        tenant.organization.name = payload.name.strip()
    if payload.description is not None:
        tenant.organization.description = payload.description.strip()
    if payload.settings_json is not None:
        tenant.organization.settings_json = payload.settings_json

    record_audit_event(
        db,
        action="org.updated",
        resource_type="organization",
        resource_id=org_id,
        organization_id=org_id,
        actor_user_id=auth.user.id,
        request=request,
    )
    db.commit()
    return _to_org_response(tenant.organization, tenant.role)


@router.post("/{org_id}/switch", response_model=OrganizationResponse)
def switch_organization(
    org_id: uuid.UUID,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> OrganizationResponse:
    tenant = resolve_tenant_context(db, auth, org_id)
    auth.session.active_organization_id = tenant.organization.id
    db.commit()
    return _to_org_response(tenant.organization, tenant.role)


@router.get("/{org_id}/members", response_model=list[MemberResponse])
def list_members(
    org_id: uuid.UUID,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[MemberResponse]:
    resolve_tenant_context(db, auth, org_id)
    rows = db.execute(
        select(OrganizationMembership, User)
        .join(User, User.id == OrganizationMembership.user_id)
        .where(OrganizationMembership.organization_id == org_id)
        .order_by(User.email.asc())
    ).all()
    return [
        MemberResponse(
            membership_id=membership.id,
            user_id=user.id,
            email=user.email,
            full_name=user.full_name,
            role=OrganizationRole(membership.role),
            created_at=membership.created_at,
        )
        for membership, user in rows
    ]


@router.post(
    "/{org_id}/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED
)
def add_member(
    org_id: uuid.UUID,
    payload: AddMemberRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MemberResponse:
    tenant = resolve_tenant_context(db, auth, org_id)
    if tenant.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise AppError(
            "Only owners and admins can manage organization members.",
            code="FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )
    if payload.role == OrganizationRole.OWNER and tenant.role != OrganizationRole.OWNER:
        raise AppError(
            "Only an owner can grant the owner role.",
            code="OWNER_ROLE_REQUIRED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    user = db.scalar(select(User).where(User.email == normalize_email(payload.email)))
    if user is None:
        raise AppError(
            "User with that email was not found.",
            code="USER_NOT_FOUND",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    existing = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == org_id,
            OrganizationMembership.user_id == user.id,
        )
    )
    if existing is not None:
        raise AppError(
            "User is already a member of this organization.",
            code="ALREADY_MEMBER",
            status_code=status.HTTP_409_CONFLICT,
        )

    membership = OrganizationMembership(
        organization_id=org_id,
        user_id=user.id,
        role=payload.role.value,
        invited_by_user_id=auth.user.id,
    )
    db.add(membership)
    db.flush()
    record_audit_event(
        db,
        action="member.added",
        resource_type="organization_membership",
        resource_id=membership.id,
        organization_id=org_id,
        actor_user_id=auth.user.id,
        request=request,
        metadata={"member_user_id": str(user.id), "role": payload.role.value},
    )
    db.commit()
    return MemberResponse(
        membership_id=membership.id,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=OrganizationRole(membership.role),
        created_at=membership.created_at,
    )


@router.patch("/{org_id}/members/{membership_id}", response_model=MemberResponse)
def update_member_role(
    org_id: uuid.UUID,
    membership_id: uuid.UUID,
    payload: UpdateMemberRoleRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> MemberResponse:
    tenant = resolve_tenant_context(db, auth, org_id)
    if tenant.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise AppError(
            "Only owners and admins can change member roles.",
            code="FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.id == membership_id,
            OrganizationMembership.organization_id == org_id,
        )
    )
    if membership is None:
        raise AppError("Member not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    current_role = OrganizationRole(membership.role)
    if (
        current_role == OrganizationRole.OWNER or payload.role == OrganizationRole.OWNER
    ) and tenant.role != OrganizationRole.OWNER:
        raise AppError(
            "Only an owner can modify owner role assignments.",
            code="OWNER_ROLE_REQUIRED",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    if (
        current_role == OrganizationRole.OWNER
        and payload.role != OrganizationRole.OWNER
        and _owner_count(db, org_id) <= 1
    ):
        raise AppError(
            "Cannot demote the last owner of an organization.",
            code="LAST_OWNER_PROTECTED",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    membership.role = payload.role.value
    user = db.get(User, membership.user_id)
    assert user is not None

    record_audit_event(
        db,
        action="member.role_updated",
        resource_type="organization_membership",
        resource_id=membership.id,
        organization_id=org_id,
        actor_user_id=auth.user.id,
        request=request,
        metadata={"previous_role": current_role.value, "new_role": payload.role.value},
    )
    db.commit()
    return MemberResponse(
        membership_id=membership.id,
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=OrganizationRole(membership.role),
        created_at=membership.created_at,
    )


@router.delete("/{org_id}/members/{membership_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    org_id: uuid.UUID,
    membership_id: uuid.UUID,
    request: Request,
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> None:
    tenant = resolve_tenant_context(db, auth, org_id)
    if tenant.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise AppError(
            "Only owners and admins can remove members.",
            code="FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    membership = db.scalar(
        select(OrganizationMembership).where(
            OrganizationMembership.id == membership_id,
            OrganizationMembership.organization_id == org_id,
        )
    )
    if membership is None:
        raise AppError("Member not found.", code="NOT_FOUND", status_code=status.HTTP_404_NOT_FOUND)

    if membership.role == OrganizationRole.OWNER.value:
        if tenant.role != OrganizationRole.OWNER:
            raise AppError(
                "Only an owner can remove another owner.",
                code="OWNER_ROLE_REQUIRED",
                status_code=status.HTTP_403_FORBIDDEN,
            )
        if _owner_count(db, org_id) <= 1:
            raise AppError(
                "Cannot remove the last owner of an organization.",
                code="LAST_OWNER_PROTECTED",
                status_code=status.HTTP_400_BAD_REQUEST,
            )

    record_audit_event(
        db,
        action="member.removed",
        resource_type="organization_membership",
        resource_id=membership.id,
        organization_id=org_id,
        actor_user_id=auth.user.id,
        request=request,
        metadata={"removed_user_id": str(membership.user_id)},
    )
    db.delete(membership)
    db.commit()


@router.get("/{org_id}/audit-logs", response_model=list[AuditLogResponse])
def list_audit_logs(
    org_id: uuid.UUID,
    limit: int = Query(default=50, ge=1, le=200),
    auth: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[AuditLogResponse]:
    tenant = resolve_tenant_context(db, auth, org_id)
    if tenant.role not in {OrganizationRole.OWNER, OrganizationRole.ADMIN}:
        raise AppError(
            "Only owners and admins can view organization audit logs.",
            code="FORBIDDEN",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    entries = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == org_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    ).all()
    return [
        AuditLogResponse(
            id=entry.id,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            actor_user_id=entry.actor_user_id,
            metadata_json=entry.metadata_json,
            created_at=entry.created_at,
        )
        for entry in entries
    ]
