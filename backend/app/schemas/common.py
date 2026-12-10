import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models import enums

Severity = Literal[enums.SEVERITY]  # type: ignore[valid-type]
Role = Literal[enums.USER_ROLES]  # type: ignore[valid-type]
Platform = Literal[enums.PLATFORMS]  # type: ignore[valid-type]

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CLIENT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _sha256(v: str | None) -> str | None:
    if v is None:
        return v
    v = v.lower()
    if not _SHA256.match(v):
        raise ValueError("must be a lowercase hex SHA-256 digest")
    return v


def _client_id(v: str) -> str:
    if not _CLIENT_ID.match(v):
        raise ValueError("must be 1-64 chars of [A-Za-z0-9._:-]")
    return v


def _not_future(v: datetime) -> datetime:
    if v.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    if v > datetime.now(UTC) + timedelta(minutes=10):  # tolerate modest clock skew
        raise ValueError("timestamp is in the future")
    return v


Sha256 = Annotated[str, AfterValidator(_sha256)]
ClientId = Annotated[str, AfterValidator(_client_id)]
PastTimestamp = Annotated[datetime, AfterValidator(_not_future)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------- auth ----------
class RegisterRequest(Strict):
    organisation_name: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    full_name: str | None = Field(default=None, max_length=200)


class LoginRequest(Strict):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class RefreshRequest(Strict):
    """Omit `refresh_token` in cookie mode (header `X-Cyberfort-Session: cookie`)."""
    refresh_token: str | None = Field(default=None, min_length=20, max_length=200)


class ChangePasswordRequest(Strict):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class TokenPair(BaseModel):
    access_token: str
    # None in cookie mode: the refresh token is then only in an httpOnly cookie.
    refresh_token: str | None
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class UserOut(ORM):
    id: uuid.UUID
    organisation_id: uuid.UUID
    email: str
    full_name: str | None
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class UserCreate(Strict):
    email: EmailStr
    password: str = Field(max_length=256)
    full_name: str | None = Field(default=None, max_length=200)
    role: Role = "viewer"


class UserUpdate(Strict):
    role: Role | None = None
    is_active: bool | None = None
    full_name: str | None = Field(default=None, max_length=200)


# ---------- devices ----------
class EnrollmentTokenCreate(Strict):
    label: str | None = Field(default=None, max_length=120)
    group_id: uuid.UUID | None = None
    max_uses: int = Field(default=1, ge=1, le=10_000)
    expires_in_hours: int = Field(default=72, ge=1)


class EnrollmentTokenOut(ORM):
    id: uuid.UUID
    label: str | None
    group_id: uuid.UUID | None
    max_uses: int
    use_count: int
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime


class EnrollmentTokenCreated(EnrollmentTokenOut):
    token: str = Field(description="Shown once. Give it to the device installer; it is not stored.")


class DeviceEnrollRequest(Strict):
    enrollment_token: str = Field(min_length=20, max_length=200)
    platform: Platform
    hostname: str = Field(min_length=1, max_length=255)
    os_name: str = Field(min_length=1, max_length=120)
    os_version: str = Field(min_length=1, max_length=80)
    os_build: str | None = Field(default=None, max_length=80)
    architecture: str | None = Field(default=None, max_length=20)
    agent_version: str = Field(min_length=1, max_length=40)
    hardware_fingerprint: Sha256 | None = None
    device_public_key: str | None = Field(
        default=None, max_length=400,
        description="Base64 SubjectPublicKeyInfo of a device-held EC P-256 key; binds token requests to it.")


class ConsumerEnrollRequest(Strict):
    """Self-enrolment of a consumer install (free trial). The hardware fingerprint is required so a
    reinstall on the same computer keeps its original trial end."""
    platform: Platform
    hostname: str = Field(min_length=1, max_length=255)
    os_name: str = Field(min_length=1, max_length=120)
    os_version: str = Field(min_length=1, max_length=80)
    os_build: str | None = Field(default=None, max_length=80)
    architecture: str | None = Field(default=None, max_length=20)
    agent_version: str = Field(min_length=1, max_length=40)
    hardware_fingerprint: Sha256
    device_public_key: str | None = Field(default=None, max_length=400)


class EntitlementOut(BaseModel):
    state: Literal["managed", "trial", "licensed", "expired"]
    protected: bool = Field(description="False when the trial has ended without a valid licence")
    trial_ends_at: datetime | None = None
    licence_expires_at: datetime | None = None
    licence_hint: str | None = Field(default=None, description="Last characters of the activated key")
    seats: int | None = None


class LicenceActivateRequest(Strict):
    licence_key: str = Field(min_length=10, max_length=64)


class DeviceEnrollResponse(BaseModel):
    device_id: uuid.UUID
    device_secret: str = Field(description="Shown once. Store in DPAPI (Windows) / Android Keystore-wrapped storage.")
    organisation_id: uuid.UUID


class DeviceProof(Strict):
    timestamp_ms: int = Field(ge=0)
    signature: str = Field(min_length=8, max_length=200, description="Base64 DER ECDSA-SHA256 signature")


class DeviceTokenRequest(Strict):
    device_id: uuid.UUID
    device_secret: str = Field(min_length=20, max_length=200)
    proof: DeviceProof | None = Field(default=None, description="Required once the device has a bound key.")


class DeviceBindKeyRequest(Strict):
    device_public_key: str = Field(min_length=40, max_length=400)
    proof: DeviceProof = Field(description="Signature by the new key, proving possession.")


class DeviceBindKeyResponse(BaseModel):
    bound: bool


class DeviceTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


class DeviceOut(ORM):
    id: uuid.UUID
    organisation_id: uuid.UUID
    platform: str
    group_id: uuid.UUID | None
    policy_id: uuid.UUID | None
    hostname: str
    os_name: str
    os_version: str
    os_build: str | None
    architecture: str | None
    agent_version: str
    status: str
    security_state: dict | None
    enrolled_at: datetime
    last_seen_at: datetime | None
    revoked_at: datetime | None
    key_bound: bool = False

    @field_validator("platform", mode="before")
    @classmethod
    def _platform(cls, v):
        return getattr(v, "code", v)


class DeviceUpdate(Strict):
    group_id: uuid.UUID | None = None
    policy_id: uuid.UUID | None = None


class GroupCreate(Strict):
    name: str = Field(min_length=1, max_length=120)
    policy_id: uuid.UUID | None = None


class GroupOut(ORM):
    id: uuid.UUID
    name: str
    policy_id: uuid.UUID | None
    created_at: datetime


class ProtectionState(Strict):
    """Agent-reported protection status. Values are what the agent observed, never defaulted server-side."""

    realtime_protection: bool | None = None
    ransomware_protection: bool | None = None
    firewall_enabled: bool | None = None
    network_protection: bool | None = None
    web_protection: bool | None = None
    usb_protection: bool | None = None
    behaviour_monitoring: bool | None = None
    os_defender_active: bool | None = None  # Microsoft Defender / Play Protect status, if readable
    signature_version: str | None = Field(default=None, max_length=40)
    engine_version: str | None = Field(default=None, max_length=40)
    ml_model_version: str | None = Field(default=None, max_length=40)
    last_full_scan_at: datetime | None = None
    last_quick_scan_at: datetime | None = None
    last_intel_sync_at: datetime | None = None
    device_integrity: Literal["ok", "warning", "compromised", "unknown"] | None = None
    # Android: values used for Security Bulletin matching (Build.VERSION.SECURITY_PATCH, Build.SOC_MANUFACTURER).
    security_patch: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
    soc_manufacturer: str | None = Field(default=None, max_length=60)
    manufacturer: str | None = Field(default=None, max_length=80)
    model: str | None = Field(default=None, max_length=80)


class HeartbeatRequest(Strict):
    agent_version: str = Field(min_length=1, max_length=40)
    os_version: str | None = Field(default=None, max_length=80)
    os_build: str | None = Field(default=None, max_length=80)
    protection: ProtectionState | None = None


class HeartbeatResponse(BaseModel):
    server_time: datetime
    policy_id: uuid.UUID | None
    policy_version: int | None
    entitlement: EntitlementOut | None = None


class SoftwareItem(Strict):
    name: str = Field(min_length=1, max_length=300)
    vendor: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, max_length=100)
    package_id: str | None = Field(default=None, max_length=300)
    install_source: str | None = Field(default=None, max_length=60)
    cpe23: str | None = Field(default=None, max_length=400)


class InventoryUpload(Strict):
    collected_at: PastTimestamp
    items: list[SoftwareItem]


class InventoryResult(BaseModel):
    total: int
    added: int
    updated: int
    removed: int


class SoftwareOut(ORM):
    id: uuid.UUID
    name: str
    vendor: str | None
    version: str | None
    package_id: str | None
    install_source: str | None
    first_seen_at: datetime
    last_seen_at: datetime


# ---------- events ----------
class SecurityEventIn(Strict):
    client_event_id: ClientId
    event_type: str = Field(pattern=r"^[a-z0-9_.]{2,80}$")
    severity: Severity
    source: str = Field(min_length=1, max_length=60)
    summary: str = Field(min_length=1, max_length=500)
    details: dict | None = None
    occurred_at: PastTimestamp


class EventBatch(Strict):
    events: list[SecurityEventIn] = Field(min_length=1)


class NetworkEventIn(Strict):
    client_event_id: ClientId
    occurred_at: PastTimestamp
    direction: Literal[enums.NET_DIRECTIONS]  # type: ignore[valid-type]
    protocol: Literal["tcp", "udp", "icmp", "dns", "other"]
    remote_host: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9.\-_]+$")
    remote_ip: str | None = Field(default=None, max_length=64)
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    process_name: str | None = Field(default=None, max_length=260)
    verdict: Literal[enums.NET_VERDICTS]  # type: ignore[valid-type]
    risk: Severity
    explanation: str | None = Field(default=None, max_length=2000)


class NetworkEventBatch(Strict):
    events: list[NetworkEventIn] = Field(min_length=1)


class IngestResult(BaseModel):
    accepted: int
    duplicates: int


class SecurityEventOut(ORM):
    id: int
    device_id: uuid.UUID
    client_event_id: str
    event_type: str
    severity: str
    source: str
    summary: str
    details: dict | None
    occurred_at: datetime
    received_at: datetime


class ThreatIn(Strict):
    threat_name: str = Field(min_length=1, max_length=200)
    family: str | None = Field(default=None, max_length=120)
    category: str | None = Field(default=None, max_length=60)
    severity: Severity
    detection_method: Literal[enums.DETECTION_METHODS]  # type: ignore[valid-type]
    confidence: float = Field(ge=0, le=1)
    explanation: str | None = Field(default=None, max_length=4000)
    action_taken: Literal["none", "quarantined", "removed", "blocked"] = "none"


class ScanResultIn(Strict):
    object_path: str = Field(min_length=1, max_length=4096)
    sha256: Sha256 | None = None
    verdict: Literal["suspicious", "malicious", "error"]
    detection_method: Literal[enums.DETECTION_METHODS] | None = None  # type: ignore[valid-type]
    threat_name: str | None = Field(default=None, max_length=200)
    confidence: float | None = Field(default=None, ge=0, le=1)
    explanation: str | None = Field(default=None, max_length=4000)
    details: dict | None = None
    threat: ThreatIn | None = None


class ScanReport(Strict):
    client_scan_id: ClientId
    scan_type: Literal[enums.SCAN_TYPES]  # type: ignore[valid-type]
    status: Literal["completed", "failed", "cancelled"]
    started_at: PastTimestamp
    finished_at: PastTimestamp
    objects_scanned: int = Field(ge=0)
    engine_version: str | None = Field(default=None, max_length=40)
    signature_version: str | None = Field(default=None, max_length=40)
    error: str | None = Field(default=None, max_length=4000)
    results: list[ScanResultIn] = Field(default_factory=list, max_length=10_000)


class ScanSessionOut(ORM):
    id: uuid.UUID
    device_id: uuid.UUID
    client_scan_id: str
    scan_type: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    objects_scanned: int
    threats_found: int
    engine_version: str | None
    signature_version: str | None
    error: str | None


class ThreatOut(ORM):
    id: uuid.UUID
    device_id: uuid.UUID
    threat_name: str
    family: str | None
    category: str | None
    severity: str
    detection_method: str
    confidence: float
    explanation: str | None
    sha256: str | None
    object_path: str | None
    status: str
    detected_at: datetime
    resolved_at: datetime | None


class ThreatStatusUpdate(Strict):
    status: Literal["allowed", "removed", "active"]
    note: str | None = Field(default=None, max_length=1000)


# ---------- policies ----------
class PolicySettings(Strict):
    """Validated policy schema. Agents apply only fields they support and report the rest as unsupported."""

    performance_profile: Literal["balanced", "maximum_protection", "low_resource", "battery_saver"] = "balanced"
    realtime_protection: bool = True
    ransomware_protection: bool = True
    usb_autoscan: bool = True
    network_protection: bool = True
    web_protection: bool = True
    pua_detection: bool = True
    quick_scan_cron: str | None = Field(default="0 12 * * *", max_length=100)
    full_scan_cron: str | None = Field(default="0 3 * * 0", max_length=100)
    auto_quarantine_min_confidence: float = Field(default=0.9, ge=0.5, le=1.0)
    patch_approval: Literal["manual", "auto_critical_kev", "auto_all_verified"] = "manual"
    intel_sync_interval_minutes: int = Field(default=60, ge=15, le=1440)
    exclusions: list[str] = Field(default_factory=list, max_length=500)
    allow_user_disable_protection: bool = False


class PolicyCreate(Strict):
    name: str = Field(min_length=1, max_length=120)
    settings: PolicySettings


class PolicyOut(ORM):
    id: uuid.UUID
    name: str
    version: int
    settings: dict
    created_at: datetime


# ---------- audit / notifications ----------
class AuditOut(ORM):
    id: int
    organisation_id: uuid.UUID | None
    actor_type: str
    actor_id: str | None
    action: str
    target_type: str | None
    target_id: str | None
    outcome: str
    ip: str | None
    request_id: str | None
    details: dict | None
    created_at: datetime
    entry_hash: str


class AuditVerifyOut(BaseModel):
    valid: bool
    checked: int
    first_bad_id: int | None
    reason: str | None


class NotificationOut(ORM):
    id: uuid.UUID
    device_id: uuid.UUID | None
    severity: str
    title: str
    body: str
    read_at: datetime | None
    created_at: datetime


class OrganisationOut(ORM):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None


# ---------- vulnerability intelligence (Phase 5) ----------
class VulnerabilityOut(BaseModel):
    id: uuid.UUID
    device_id: uuid.UUID
    hostname: str
    cve_id: str
    status: str
    risk_score: float | None
    severity: str | None
    cvss_score: float | None
    in_cisa_kev: bool
    epss_percentile: float | None
    summary: str
    match_evidence: dict
    risk_factors: dict | None
    assessed_at: datetime
    resolved_at: datetime | None


class DeviceVulnerabilityItem(BaseModel):
    """One vulnerable program (or the OS) on the calling device, with every CVE that matched it."""
    subject: str
    installed_version: str | None
    fixed_version: str | None  # lowest version that fixes every matched CVE, when the feeds record one
    status: Literal["affected", "needs_review"]
    severity: str | None
    risk_score: float | None
    in_cisa_kev: bool
    is_os: bool
    cve_ids: list[str]
    advice: str


class DeviceVulnerabilitiesOut(BaseModel):
    assessed_at: datetime | None
    inventory_at: datetime | None
    items: list[DeviceVulnerabilityItem]


class VulnerabilityStatusUpdate(Strict):
    status: Literal["mitigated", "needs_review"]
    note: str = Field(min_length=3, max_length=1000)


class CveAffectedOut(ORM):
    vendor: str
    product: str
    ecosystem: str | None
    cpe23_criteria: str | None
    version_exact: str | None
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None
    target_platform: str | None


class CveOut(ORM):
    cve_id: str
    description: str
    published_at: datetime
    last_modified_at: datetime
    vuln_status: str | None
    cvss_version: str | None
    cvss_vector: str | None
    cvss_score: float | None
    severity: str | None
    attack_vector: str | None
    cwe_ids: list | None
    references: list | None
    in_cisa_kev: bool
    kev_date_added: datetime | None
    kev_due_date: datetime | None
    kev_ransomware_use: str | None
    epss_score: float | None
    epss_percentile: float | None


class CveDetailOut(CveOut):
    affected: list[CveAffectedOut]


class IntelSourceOut(ORM):
    id: int
    name: str
    kind: str
    enabled: bool
    last_sync_started_at: datetime | None
    last_success_at: datetime | None
    last_error: str | None


class ContentPackageOut(ORM):
    component: str
    channel: str
    version: int
    artifact_url: str
    sha256: str
    size_bytes: int
    signing_key_id: str


class IntegrityChallengeOut(BaseModel):
    nonce: str
    expires_at: datetime


class IntegrityVerdictIn(Strict):
    integrity_token: str = Field(min_length=20, max_length=20_000)


class IntegrityVerdictOut(BaseModel):
    device_integrity: str
    device_labels: list[str]
    app_verdict: str | None
    licensing: str | None


class LicenceCreate(Strict):
    customer_email: EmailStr | None = None
    seats: int = Field(default=1, ge=1, le=1000)
    valid_days: int | None = Field(default=365, ge=1, le=3650, description="None = never expires")
    send_email: bool = False


class LicenceOut(ORM):
    id: uuid.UUID
    key_hint: str
    plan: str
    seats: int
    status: str
    expires_at: datetime | None
    customer_email: str | None
    provider: str
    provider_ref: str | None
    emailed_at: datetime | None
    created_at: datetime
    revoked_at: datetime | None
    devices_in_use: int = 0


class LicenceKeyOut(BaseModel):
    licence: LicenceOut
    licence_key: str = Field(description="Shown once; only a hash is stored")
    emailed: bool = False


class PublicSiteConfig(BaseModel):
    product_name: str
    trial_days: int
    price_label: str
    checkout: dict | None = Field(description="Paddle.js settings, or null when buying is not set up")
    download_available: bool
    support_email: str | None
