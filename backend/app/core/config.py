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
    # Single-process deployments (one free web instance) may keep rate-limit counters in memory.
    single_instance: bool = False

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

    # Consumer edition (public download, free trial, paid licence keys). Self-enrolment without an
    # enrolment token is enabled only when consumer_org_slug names an existing organisation; every
    # self-enrolled device belongs to it.
    consumer_org_slug: str | None = None
    trial_days: int = Field(default=14, ge=1, le=90)
    # A one-time (non-subscription) purchase is valid this many days; subscriptions follow their billing period.
    licence_one_time_days: int = Field(default=365, ge=1)
    licence_grace_days: int = Field(default=3, ge=0, le=30)
    # A seat held by a device not seen for this many days is released when another device activates the key.
    licence_stale_seat_days: int = Field(default=7, ge=1)
    rate_limit_consumer_enroll: str = "5/3600"
    rate_limit_licence_activate: str = "10/3600"

    # Paddle Billing (merchant of record). The webhook secret verifies Paddle-Signature; the API key
    # (read customers) looks up the buyer's email; the client token and price id drive the website checkout.
    paddle_environment: Literal["sandbox", "production"] = "sandbox"
    paddle_webhook_secret: str | None = None
    paddle_api_key: str | None = None
    paddle_client_token: str | None = None
    paddle_price_id: str | None = None
    price_label: str = "$29.99 / year"

    # Outgoing email (licence keys). Any SMTP relay: Brevo, Resend, Mailgun, Gmail app password...
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from: str | None = None  # e.g. "CYBERFORT <licences@example.com>"
    smtp_tls: Literal["starttls", "ssl", "none"] = "starttls"
    support_email: str | None = None

    # Public website and downloads. The installer is served from the latest *published* GitHub release
    # of download_repo; a token with read access is needed when the repository is private.
    site_enabled: bool = False
    public_url: str | None = None  # e.g. https://cyberfort.onrender.com (used in emails)
    product_name: str = "CYBERFORT"
    seller_name: str = "CYBERFORT"  # legal name shown in the terms / refund policy
    download_repo: str | None = None  # "owner/repo"
    download_token: str | None = None
    download_asset_prefix: str = "CyberfortSetup-"

    cors_origins: list[str] = Field(default_factory=list)
    trust_forwarded_for: bool = False
    # Directory with the built admin portal (portal/dist). When set, the API also serves the portal on
    # the same origin (single-service hosting such as Render's free tier).
    portal_dir: str | None = None
    # URL prefix of the portal when served by the API. "/" keeps the portal at the site root; with the
    # public website enabled the hosted image serves it under /console/.
    portal_base: str = "/"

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
            if not self.redis_url and not self.single_instance:
                raise ValueError("CYBERFORT_REDIS_URL is required in production (shared rate limiting); "
                                 "set CYBERFORT_SINGLE_INSTANCE=true only for a one-process deployment")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
