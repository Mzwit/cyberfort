"""Runtime configuration, loaded from environment variables (prefix CYBERFORT_)."""
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Refused at startup when CYBERFORT_ENVIRONMENT=production (see _check_production_secrets).
_INSECURE_DEV_SECRET = "dev-only-insecure-secret-change-me-0123456789abcdef"  # noqa: S105


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CYBERFORT_", env_file=".env", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+psycopg://cyberfort:devpass@localhost:5432/cyberfort"
    redis_url: str | None = None

    # JWT signing. HS256 with a >=32 byte secret; key id allows rotation.
    jwt_secret: str = _INSECURE_DEV_SECRET
    jwt_key_id: str = "k1"
    jwt_previous_secrets: dict[str, str] = Field(default_factory=dict)  # kid -> secret, verify-only
    jwt_issuer: str = "cyberfort"
    user_access_token_minutes: int = 15
    refresh_token_days: int = 14
    device_access_token_minutes: int = 30

    # Account protection
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    password_min_length: int = 12

    # Rate limits: "count/seconds"
    rate_limit_login: str = "10/60"
    rate_limit_enroll: str = "20/60"
    rate_limit_device_token: str = "30/60"  # noqa: S105

    # Enrolment
    enrollment_token_max_hours: int = 24 * 30

    # Retention (days)
    retention_security_events_days: int = 180
    retention_network_events_days: int = 30
    retention_audit_logs_days: int = 365
    retention_notifications_days: int = 90

    # Ingest limits
    max_events_per_batch: int = 500
    max_inventory_items: int = 5000
    # Hard cap on any request body, enforced before JSON parsing (also for chunked uploads).
    max_request_bytes: int = 8 * 1024 * 1024

    # Vulnerability intelligence (Phase 5)
    nvd_api_key: str | None = None
    nvd_initial_backfill_days: int = 120  # first sync window; a full backfill is a separate one-off job
    osv_android_url: str = "https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"
    intel_default_device_criticality: float = Field(default=0.5, ge=0, le=1)
    # Content-signing public keys "key_id": "hex". The backend only *verifies* packages produced by the
    # offline signing pipeline (cfscan sign / HSM); it never holds a private key.
    content_public_keys: dict[str, str] = Field(default_factory=dict)
    # Play Integrity (Android). Verification is disabled unless the package name and a Google service
    # account with access to the Play Integrity API are configured.
    play_integrity_package_name: str | None = None
    play_integrity_service_account_file: str | None = None
    # Base64url SHA-256 digests of the release signing certificate(s); empty = do not pin.
    play_integrity_cert_digests: list[str] = Field(default_factory=list)
    play_integrity_max_age_seconds: int = 600
    # Device key binding: when true, enrolment must include a P-256 public key and every device token
    # request must carry a signature from the matching private key (Android Keystore / Windows CNG).
    device_binding_required: bool = False
    # Self-service sign-up (POST /auth/register creates a new organisation). None = allowed only outside
    # production; production deployments bootstrap the owner with `python -m app.cli create-owner`.
    allow_self_registration: bool | None = None
    device_proof_max_skew_seconds: int = 300

    cors_origins: list[str] = Field(default_factory=list)
    trust_forwarded_for: bool = False
    # Directory with the built admin portal (portal/dist). When set, the API also serves the portal on
    # the same origin (single-service hosting such as Render's free tier).
    portal_dir: str | None = None

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, v: str) -> str:
        # Hosted Postgres (Neon, Render, Supabase) hands out postgres:// or postgresql:// URLs.
        for prefix in ("postgres://", "postgresql://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix):]
        return v

    @model_validator(mode="after")
    def _check_production_secrets(self) -> "Settings":
        if self.environment == "production":
            if self.jwt_secret == _INSECURE_DEV_SECRET or len(self.jwt_secret) < 32:
                raise ValueError("CYBERFORT_JWT_SECRET must be set to a strong (>=32 char) secret in production")
            if not self.redis_url:
                raise ValueError("CYBERFORT_REDIS_URL is required in production (shared rate limiting)")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
