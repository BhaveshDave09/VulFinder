"""Aggregated API v1 router."""

from fastapi import APIRouter

from backend.app.api.v1.health import router as health_router
from backend.app.auth.router import router as auth_router
from backend.app.findings.router import router as findings_router
from backend.app.integrations.router import router as integrations_router
from backend.app.organizations.router import router as organizations_router
from backend.app.projects.router import router as projects_router
from backend.app.remediation.router import router as remediation_router
from backend.app.scans.router import router as scans_router
from backend.app.targets.router import router as targets_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(projects_router)
api_v1_router.include_router(integrations_router)
api_v1_router.include_router(targets_router)
api_v1_router.include_router(scans_router)
api_v1_router.include_router(findings_router)
api_v1_router.include_router(remediation_router)
