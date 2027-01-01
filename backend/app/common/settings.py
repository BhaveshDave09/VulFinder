"""Pydantic settings loaded from environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application configuration. Never hardcode production secrets."""

    model_config = SettingsConfigDict(
        env_file=(".env", "backend/.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="VulFinder")
    app_version: str = Field(default="0.1.0")
    environment: Literal["development", "test", "staging", "production"] = Field(
        default="development"
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(default="INFO")
    api_v1_prefix: str = Field(default="/api/v1")

    database_url: str = Field(
        default="postgresql+psycopg://vulfinder:change_me_local_dev_only@localhost:5432/vulfinder"
    )
    redis_url: str = Field(default="redis://localhost:6379/0")
    secret_key: str = Field(default="change_me_local_dev_only")
    cors_origins: str = Field(default="http://localhost:3000")
    frontend_base_url: str = Field(default="http://localhost:3000")

    # Session & CSRF cookie settings
    session_cookie_name: str = Field(default="vulfinder_session")
    csrf_cookie_name: str = Field(default="vulfinder_csrf")
    session_ttl_hours: int = Field(default=24, ge=1, le=720)
    cookie_secure: bool | None = Field(default=None)
    cookie_samesite: Literal["lax", "strict", "none"] = Field(default="lax")
    cookie_domain: str | None = Field(default=None)

    # Single-use auth token lifetimes
    email_verify_token_ttl_hours: int = Field(default=24, ge=1, le=168)
    password_reset_token_ttl_minutes: int = Field(default=30, ge=5, le=240)

    # Development-only email capture (never enabled in production)
    expose_dev_email_tokens: bool = Field(default=False)

    # GitHub App integration (minimal permissions; never hardcode private keys)
    github_app_id: str | None = Field(default=None)
    github_app_slug: str | None = Field(default=None)
    github_app_private_key_path: str | None = Field(default=None)
    github_app_private_key_pem: str | None = Field(default=None)
    github_webhook_secret: str | None = Field(default=None)
    github_api_base_url: str = Field(default="https://api.github.com")
    github_state_ttl_minutes: int = Field(default=15, ge=1, le=60)

    # Live website target verification & authorization
    target_verification_ttl_days: int = Field(default=90, ge=1, le=365)

    # AI Model Provider (Gemini API default; keys never exposed to browser)
    llm_provider: str = Field(default="gemini")
    llm_api_key: str | None = Field(default=None)
    gemini_api_key: str | None = Field(default=None)
    gemini_model: str = Field(default="gemini-2.5-flash")
    gemini_api_base_url: str = Field(default="https://generativelanguage.googleapis.com/v1beta")
    llm_timeout_seconds: int = Field(default=30, ge=5, le=180)
    llm_max_retries: int = Field(default=2, ge=0, le=5)

    @property
    def effective_gemini_api_key(self) -> str | None:
        return self.gemini_api_key or self.llm_api_key

    @field_validator("api_v1_prefix")
    @classmethod
    def normalize_prefix(cls, value: str) -> str:
        stripped = value.strip().rstrip("/")
        if not stripped:
            return "/api/v1"
        return stripped if stripped.startswith("/") else f"/{stripped}"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def effective_cookie_secure(self) -> bool:
        """Secure cookies default ON in staging/production, OFF only in local dev/test."""
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.environment in {"staging", "production"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
