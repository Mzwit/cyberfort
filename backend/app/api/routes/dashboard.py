"""Read-only aggregates for the administration portal.

Every number here is a count over rows the agents and feeds actually reported. There is deliberately
no composite "security score": the portal shows the underlying facts instead.
"""
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import func, select

from app.api.deps import DB, require
from app.core.rbac import Perm
from app.models import (
    AiModel,
    CveRecord,
    DetectedThreat,
    Device,
    DevicePlatform,
    ScanSession,
    UpdatePackage,
    User,
    VulnerabilityAssessment,
)

router = APIRouter(tags=["dashboard"])

STALE_AFTER = timedelta(hours=24)
OPEN = ("affected", "needs_review")


class TopVulnerability(BaseModel):
    assessment_id: str
    device_id: str
    hostname: str
    cve_id: str
    status: str
    severity: str | None
    risk_score: float | None
    in_cisa_kev: bool


class DashboardSummary(BaseModel):
    generated_at: datetime
    stale_after_hours: int
    devices: dict
    protection: dict
    threats: dict
    vulnerabilities: dict
    scans: dict
    top_vulnerabilities: list[TopVulnerability]


@router.get("/dashboard/summary", response_model=DashboardSummary)
def summary(db: DB, user: User = require(Perm.DEVICES_READ)):
    org = user.organisation_id
    now = datetime.now(UTC)
    week = now - timedelta(days=7)

    devs = db.execute(
        select(Device.status, DevicePlatform.code, Device.last_seen_at, Device.security_state)
        .join(DevicePlatform, DevicePlatform.id == Device.platform_id)
        .where(Device.organisation_id == org)
    ).all()
    active = [d for d in devs if d.status == "active"]
    by_platform: dict[str, int] = {}
    for d in active:
        by_platform[d.code] = by_platform.get(d.code, 0) + 1
    stale = [d for d in active if d.last_seen_at is None or now - d.last_seen_at > STALE_AFTER]

    # Protection facts come only from fresh reports; stale devices are counted as "no recent report".
    fresh = [d for d in active if d not in stale]
    def count(key: str, value) -> int:
        return sum(1 for d in fresh if (d.security_state or {}).get(key, None) == value)

    protection = {
        "reporting": len(fresh),
        "no_recent_report": len(stale),
        "realtime_on": count("realtime_protection", True),
        "realtime_off": count("realtime_protection", False),
        "realtime_unknown": sum(1 for d in fresh if (d.security_state or {}).get("realtime_protection") is None),
        "integrity_compromised": count("device_integrity", "compromised"),
        "integrity_warning": count("device_integrity", "warning"),
    }

    tq = (select(DetectedThreat.severity, func.count())
          .join(Device, Device.id == DetectedThreat.device_id)
          .where(Device.organisation_id == org, DetectedThreat.status == "active")
          .group_by(DetectedThreat.severity))
    active_threats = dict(db.execute(tq).all())
    threats_7d = db.scalar(select(func.count()).select_from(DetectedThreat)
                           .join(Device, Device.id == DetectedThreat.device_id)
                           .where(Device.organisation_id == org, DetectedThreat.detected_at >= week))

    vbase = (select(VulnerabilityAssessment, CveRecord, Device)
             .join(Device, Device.id == VulnerabilityAssessment.device_id)
             .join(CveRecord, CveRecord.cve_id == VulnerabilityAssessment.cve_id)
             .where(Device.organisation_id == org, Device.status == "active",
                    VulnerabilityAssessment.status.in_(OPEN)))
    vsev = db.execute(
        select(CveRecord.severity, VulnerabilityAssessment.status, func.count())
        .join(VulnerabilityAssessment, CveRecord.cve_id == VulnerabilityAssessment.cve_id)
        .join(Device, Device.id == VulnerabilityAssessment.device_id)
        .where(Device.organisation_id == org, Device.status == "active", VulnerabilityAssessment.status.in_(OPEN))
        .group_by(CveRecord.severity, VulnerabilityAssessment.status)
    ).all()
    affected_by_sev: dict[str, int] = {}
    needs_review = 0
    for sev, st, n in vsev:
        if st == "affected":
            key = (sev or "unscored").lower()
            affected_by_sev[key] = affected_by_sev.get(key, 0) + n
        else:
            needs_review += n
    kev_open = db.scalar(select(func.count()).select_from(vbase.where(CveRecord.in_cisa_kev.is_(True)).subquery()))
    devices_affected = db.scalar(
        select(func.count(func.distinct(VulnerabilityAssessment.device_id)))
        .join(Device, Device.id == VulnerabilityAssessment.device_id)
        .where(Device.organisation_id == org, Device.status == "active", VulnerabilityAssessment.status == "affected"))
    top = db.execute(vbase.order_by(CveRecord.in_cisa_kev.desc(),
                                    VulnerabilityAssessment.risk_score.desc().nulls_last()).limit(10)).all()

    scans = db.execute(
        select(ScanSession.status, func.count()).join(Device, Device.id == ScanSession.device_id)
        .where(Device.organisation_id == org, ScanSession.started_at >= week).group_by(ScanSession.status)
    ).all()

    return DashboardSummary(
        generated_at=now,
        stale_after_hours=int(STALE_AFTER.total_seconds() // 3600),
        devices={"total": len(devs), "active": len(active), "revoked": len(devs) - len(active),
                 "by_platform": by_platform, "seen_last_24h": len(fresh), "stale": len(stale)},
        protection=protection,
        threats={"active_by_severity": active_threats, "active_total": sum(active_threats.values()),
                 "detected_last_7d": threats_7d},
        vulnerabilities={"affected_by_severity": affected_by_sev, "affected_total": sum(affected_by_sev.values()),
                         "needs_review": needs_review, "kev_open": kev_open, "devices_affected": devices_affected},
        scans={"last_7d_by_status": dict(scans)},
        top_vulnerabilities=[TopVulnerability(
            assessment_id=str(a.id), device_id=str(d.id), hostname=d.hostname, cve_id=c.cve_id, status=a.status,
            severity=c.severity.lower() if c.severity else None, risk_score=a.risk_score, in_cisa_kev=c.in_cisa_kev,
        ) for a, c, d in top],
    )


class ContentPackageRow(BaseModel):
    id: str
    component: str
    channel: str
    platform: str | None
    version: int
    status: str
    rollout_percent: int
    sha256: str
    signing_key_id: str
    created_at: datetime
    released_at: datetime | None


class AiModelRow(BaseModel):
    id: str
    name: str
    version: str
    task: str
    framework: str
    status: str
    artifact_sha256: str
    dataset_manifest: dict | None
    metrics: dict | None
    approved_at: datetime | None
    created_at: datetime


@router.get("/content-packages", response_model=list[ContentPackageRow])
def content_packages(db: DB, user: User = require(Perm.AUDIT_READ)):
    """Platform-wide signed content (signatures, YARA, CVE rules, ML models) as published."""
    rows = db.execute(select(UpdatePackage).order_by(UpdatePackage.created_at.desc()).limit(200)).scalars()
    return [ContentPackageRow(**{k: getattr(r, k) for k in ContentPackageRow.model_fields if k != "id"}, id=str(r.id))
            for r in rows]


@router.get("/ai-models", response_model=list[AiModelRow])
def ai_models(db: DB, user: User = require(Perm.AUDIT_READ)):
    rows = db.execute(select(AiModel).order_by(AiModel.created_at.desc()).limit(200)).scalars()
    return [AiModelRow(**{k: getattr(r, k) for k in AiModelRow.model_fields if k != "id"}, id=str(r.id)) for r in rows]
