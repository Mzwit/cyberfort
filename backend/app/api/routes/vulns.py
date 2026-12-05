"""Vulnerability intelligence API (Phase 5): device findings, CVE details, feed status, signed content."""
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select

from app.api.deps import DB, CurrentDevice, client_ip, require
from app.core.rbac import Perm
from app.intel import content
from app.models import (
    CveAffectedProduct,
    CveRecord,
    Device,
    ThreatIntelligenceSource,
    UpdatePackage,
    User,
    VulnerabilityAssessment,
)
from app.schemas.common import (
    ContentPackageOut,
    CveAffectedOut,
    CveDetailOut,
    CveOut,
    IntelSourceOut,
    VulnerabilityOut,
    VulnerabilityStatusUpdate,
)
from app.services import audit

router = APIRouter(tags=["vulnerabilities"])
agent_router = APIRouter(prefix="/agent", tags=["agent"])


def _row(a: VulnerabilityAssessment, d: Device, c: CveRecord) -> VulnerabilityOut:
    return VulnerabilityOut(
        id=a.id, device_id=d.id, hostname=d.hostname, cve_id=c.cve_id, status=a.status, risk_score=a.risk_score,
        severity=c.severity, cvss_score=c.cvss_score, in_cisa_kev=c.in_cisa_kev, epss_percentile=c.epss_percentile,
        summary=(c.description or "")[:300], match_evidence=a.match_evidence, risk_factors=a.risk_factors,
        assessed_at=a.assessed_at, resolved_at=a.resolved_at)


@router.get("/vulnerabilities", response_model=list[VulnerabilityOut])
def list_vulnerabilities(
    db: DB, user: User = require(Perm.DEVICES_READ), device_id: uuid.UUID | None = None,
    status_: Annotated[Literal["affected", "needs_review", "mitigated", "patched", "open"], Query(alias="status")] = "open",
    kev_only: bool = False, min_risk: Annotated[float, Query(ge=0, le=100)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 200,
):
    """Prioritised list: KEV-listed first, then by risk score. `open` = affected + needs_review."""
    q = (select(VulnerabilityAssessment, Device, CveRecord)
         .join(Device, Device.id == VulnerabilityAssessment.device_id)
         .join(CveRecord, CveRecord.cve_id == VulnerabilityAssessment.cve_id)
         .where(Device.organisation_id == user.organisation_id))
    q = q.where(VulnerabilityAssessment.status.in_(["affected", "needs_review"]) if status_ == "open"
                else VulnerabilityAssessment.status == status_)
    if device_id:
        q = q.where(Device.id == device_id)
    if kev_only:
        q = q.where(CveRecord.in_cisa_kev.is_(True))
    if min_risk:
        q = q.where(VulnerabilityAssessment.risk_score >= min_risk)
    q = q.order_by(CveRecord.in_cisa_kev.desc(), VulnerabilityAssessment.risk_score.desc().nulls_last(),
                   VulnerabilityAssessment.cve_id).limit(limit)
    return [_row(a, d, c) for a, d, c in db.execute(q).all()]


@router.patch("/vulnerabilities/{assessment_id}", response_model=VulnerabilityOut)
def update_vulnerability(assessment_id: uuid.UUID, body: VulnerabilityStatusUpdate, db: DB, request: Request,
                         user: User = require(Perm.THREATS_MANAGE)):
    a = db.get(VulnerabilityAssessment, assessment_id)
    d = db.get(Device, a.device_id) if a else None
    if a is None or d is None or d.organisation_id != user.organisation_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    old = a.status
    a.status = body.status
    a.match_evidence = {**a.match_evidence, "operator_note": body.note, "operator_id": str(user.id),
                        "operator_at": datetime.now(UTC).isoformat()}
    audit.record(db, action="vulnerability.status_change", actor_type="user", actor_id=user.id,
                 organisation_id=user.organisation_id, target_type="vulnerability_assessment", target_id=a.id,
                 ip=client_ip(request), details={"from": old, "to": body.status, "cve": a.cve_id, "note": body.note})
    db.commit()
    return _row(a, d, db.get(CveRecord, a.cve_id))


@router.get("/cves/{cve_id}", response_model=CveDetailOut)
def get_cve(cve_id: str, db: DB, user: User = require(Perm.DEVICES_READ)):
    rec = db.get(CveRecord, cve_id.upper())
    if rec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "CVE not in the local intelligence database")
    affected = db.scalars(select(CveAffectedProduct).where(CveAffectedProduct.cve_id == rec.cve_id).limit(500)).all()
    return CveDetailOut(**CveOut.model_validate(rec).model_dump(),
                        affected=[CveAffectedOut.model_validate(r) for r in affected])


@router.get("/intel/sources", response_model=list[IntelSourceOut])
def intel_sources(db: DB, user: User = require(Perm.DEVICES_READ)):
    return db.scalars(select(ThreatIntelligenceSource).order_by(ThreatIntelligenceSource.id)).all()


@agent_router.get("/content", response_model=list[ContentPackageOut])
def agent_content(device: CurrentDevice, db: DB, channel: Literal["stable", "beta", "canary"] = "stable"):
    """Latest released signed package per component for this device's platform and rollout bucket.
    Agents download the artifact, verify signature/version locally, and only then install it."""
    platform = device.platform.code
    rows = db.scalars(select(UpdatePackage).where(
        UpdatePackage.channel == channel, UpdatePackage.status == "released",
        (UpdatePackage.platform.is_(None)) | (UpdatePackage.platform == platform))
        .order_by(UpdatePackage.component, UpdatePackage.version.desc())).all()
    latest: dict[str, UpdatePackage] = {}
    for p in rows:
        if p.component not in latest and content.in_rollout(device.id, p):
            latest[p.component] = p
    return list(latest.values())
