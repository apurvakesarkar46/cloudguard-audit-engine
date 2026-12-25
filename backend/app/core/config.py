"""Application settings loaded from environment variables."""

from __future__ import annotations

import logging
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# Insecure placeholder string from .env.example; never accept silently in production.
_PLACEHOLDER_SECRET = "change-me-in-production-use-strong-random-secret"
_EPHEMERAL_DEV_SECRET = secrets.token_urlsafe(48)


class Settings(BaseSettings):
    """Typed runtime configuration for CloudGuard Audit."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "CloudGuard Audit"
    app_env: str = "development"
    app_version: str = "1.0.0"
    log_level: str = "INFO"

    # Security / Auth
    jwt_secret_key: str = ""
    jwt_access_token_expire_minutes: int = 60
    cookie_name: str = "cg_session"
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    # Demo account (only created when demo_mode=True)
    demo_mode: bool = True
    demo_user_email: str = "analyst@cloudguard.dev"
    demo_user_password: str = "CloudGuard!2026"
    demo_user_name: str = "Demo Security Analyst"

    # Brute-force protection
    login_max_attempts: int = 5
    login_window_seconds: int = 300

    # CORS
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )

    # Database
    database_url: str = "sqlite:///./data/cloudguard.db"

    # Upload / Snapshot Limits
    max_upload_size_mb: int = 5
    max_resources_per_snapshot: int = 1000
    retain_raw_snapshot: bool = False

    # Audit Policy Thresholds
    iam_max_access_key_age_days: int = 90
    comp_allow_public_ip: bool = False

    # Optional Read-Only Live Connectors (disabled until configured)
    aws_connector_enabled: bool = False
    azure_connector_enabled: bool = False
    gcp_connector_enabled: bool = False

    # Sample fixtures directory
    sample_data_dir: str = str(Path(__file__).resolve().parents[3] / "sample_data")

    @field_validator("max_upload_size_mb")
    @classmethod
    def validate_upload_size(cls, v: int) -> int:
        if v < 1 or v > 50:
            raise ValueError("max_upload_size_mb must be between 1 and 50")
        return v

    @field_validator("max_resources_per_snapshot")
    @classmethod
    def validate_max_resources(cls, v: int) -> int:
        if v < 1 or v > 10000:
            raise ValueError("max_resources_per_snapshot must be between 1 and 10000")
        return v

    @field_validator("cookie_samesite")
    @classmethod
    def validate_samesite(cls, v: str) -> str:
        lower = v.lower()
        if lower not in {"lax", "strict", "none"}:
            raise ValueError("cookie_samesite must be lax, strict, or none")
        return lower

    @property
    def effective_jwt_secret(self) -> str:
        """Return a strong JWT secret; refuse placeholders in production."""
        key = self.jwt_secret_key.strip()
        if not key or key == _PLACEHOLDER_SECRET:
            if self.app_env.lower() == "production":
                raise RuntimeError(
                    "JWT_SECRET_KEY must be set to a strong random value in production."
                )
            return _EPHEMERAL_DEV_SECRET
        return key

    @property
    def max_upload_size_bytes(self) -> int:
        return self.max_upload_size_mb * 1024 * 1024

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    settings = Settings()
    if (
        not settings.jwt_secret_key.strip()
        or settings.jwt_secret_key.strip() == _PLACEHOLDER_SECRET
    ) and not settings.is_production:
        logger.warning(
            "Using ephemeral development JWT secret. Set JWT_SECRET_KEY in .env "
            "for persistent sessions and before any deployment."
        )
    return settings
