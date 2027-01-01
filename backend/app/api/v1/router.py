"""Aggregated API v1 router."""

from fastapi import APIRouter

from backend.app.api.v1.health import router as health_router
from backend.app.auth.router import router as auth_router
from backend.app.organizations.router import router as organizations_router
from backend.app.projects.router import router as projects_router

api_v1_router = APIRouter()
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(projects_router)
