"""Vulnerability intelligence API (Phase 5): device findings, CVE details, feed status, signed content."""
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

import httpx
from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from app.api.deps import DB, CurrentDevice, client_ip, require
from app.core.config import get_settings
from app.core.rbac import Perm
from app.intel import content, versions
from app.models import (
    CveAffectedProduct,
    CveRecord,
    Device,
    InstalledSoftware,
    ThreatIntelligenceSource,
    UpdatePackage,
    User,
    VulnerabilityAssessment,
)
from app.schemas.common import (
    ContentPackageOut,
    DeviceVulnerabilitiesOut,
    DeviceVulnerabilityItem,
    CveAffectedOut,
    CveDetailOut,
    CveOut,
    IntelSourceOut,
    VulnerabilityOut,
    VulnerabilityStatusUpdate,
)
from app.services import audit, licensing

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


_GH_ASSET = re.compile(r"^https://api\.github\.com/repos/[\w.-]+/[\w.-]+/releases/assets/\d+$")


def _agent_url(request: Request, p: UpdatePackage) -> ContentPackageOut:
    """Packages kept as private GitHub release assets are downloaded through this server, which hands
    out a short-lived GitHub URL; anything else is downloaded directly."""
    out = ContentPackageOut.model_validate(p)
    if _GH_ASSET.match(p.artifact_url):
        out.artifact_url = str(request.url_for("agent_content_artifact", package_id=str(p.id)))
    return out


@agent_router.get("/content/{package_id}/artifact", include_in_schema=False, name="agent_content_artifact")
def agent_content_artifact(package_id: uuid.UUID, device: CurrentDevice, db: DB):
    p = db.get(UpdatePackage, package_id)
    if p is None or p.status != "released" or not content.in_rollout(device.id, p):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Package not found")
    if not licensing.entitlement(db, device).protected:
        raise HTTPException(status.HTTP_402_PAYMENT_REQUIRED, "A licence is required for updates")
    if not _GH_ASSET.match(p.artifact_url):
        return RedirectResponse(p.artifact_url, status_code=302)
    s = get_settings()
    headers = {"Accept": "application/octet-stream", "X-GitHub-Api-Version": "2022-11-28",
               "User-Agent": "cyberfort-content"}
    if s.download_token:
        headers["Authorization"] = f"Bearer {s.download_token}"
    try:
        r = httpx.get(p.artifact_url, headers=headers, timeout=10, follow_redirects=False)
    except httpx.HTTPError:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Content store unavailable") from None
    loc = r.headers.get("location", "")
    if r.status_code in (301, 302, 303, 307, 308) and loc.startswith("https://"):
        return RedirectResponse(loc, status_code=302)
    raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Content store unavailable")


@agent_router.get("/content", response_model=list[ContentPackageOut])
def agent_content(device: CurrentDevice, db: DB, request: Request,
                  channel: Literal["stable", "beta", "canary"] = "stable"):
    """Latest released signed package per component for this device's platform and rollout bucket.
    Agents download the artifact, verify signature/version locally, and only then install it."""
    if not licensing.entitlement(db, device).protected:
        return []  # trial over and no licence: no content updates until a key is activated
    platform = device.platform.code
    rows = db.scalars(select(UpdatePackage).where(
        UpdatePackage.channel == channel, UpdatePackage.status == "released",
        (UpdatePackage.platform.is_(None)) | (UpdatePackage.platform == platform))
        .order_by(UpdatePackage.component, UpdatePackage.version.desc())).all()
    latest: dict[str, UpdatePackage] = {}
    for p in rows:
        if p.component not in latest and content.in_rollout(device.id, p):
            latest[p.component] = p
    return [_agent_url(request, p) for p in latest.values()]


_SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _fixed_version(evidence: list[dict]) -> str | None:
    """The version that fixes every matched CVE: the highest end_excluding bound, if all have one."""
    best = None
    for ev in evidence:
        end = (ev.get("range") or {}).get("end_excluding")
        if not end:
            return None
        if best is None or (versions.compare(end, best) or 0) > 0:
            best = end
    return best


@agent_router.get("/vulnerabilities", response_model=DeviceVulnerabilitiesOut)
def agent_vulnerabilities(device: CurrentDevice, db: DB):
    """Vulnerability scan result for the calling device: open findings grouped per program (or the OS),
    most urgent first. Matching runs on the server against the uploaded inventory and OS build."""
    rows = db.execute(
        select(VulnerabilityAssessment, CveRecord, InstalledSoftware)
        .join(CveRecord, CveRecord.cve_id == VulnerabilityAssessment.cve_id)
        .outerjoin(InstalledSoftware, InstalledSoftware.id == VulnerabilityAssessment.installed_software_id)
        .where(VulnerabilityAssessment.device_id == device.id,
               VulnerabilityAssessment.status.in_(["affected", "needs_review"]))).all()
    groups: dict = {}
    for a, c, sw in rows:
        groups.setdefault(a.installed_software_id, []).append((a, c, sw))
    items = []
    for sw_id, members in groups.items():
        sw = members[0][2]
        evidence = [m[0].match_evidence or {} for m in members]
        subject = sw.name if sw else (evidence[0].get("subject") or device.os_name or "Windows")
        installed = sw.version if sw else evidence[0].get("installed_version")
        affected = any(m[0].status == "affected" for m in members)
        fixed = _fixed_version(evidence)
        sev = max((m[1].severity for m in members if m[1].severity), key=lambda s: _SEVERITY_ORDER.get(s.upper(), 0), default=None)
        risk_scores = [m[0].risk_score for m in members if m[0].risk_score is not None]
        if sw is None:
            advice = "Install the latest Windows updates (Settings > Windows Update)."
        elif fixed:
            advice = f"Update {subject} to version {fixed} or later."
        else:
            advice = f"Update {subject} to its latest version."
        if not affected:
            advice += " This match is not certain: check the version before acting."
        members.sort(key=lambda m: (not m[1].in_cisa_kev, -(m[0].risk_score or 0)))
        items.append(DeviceVulnerabilityItem(
            subject=subject, installed_version=installed, fixed_version=fixed,
            status="affected" if affected else "needs_review", severity=sev,
            risk_score=max(risk_scores) if risk_scores else None,
            in_cisa_kev=any(m[1].in_cisa_kev for m in members), is_os=sw is None,
            cve_ids=[m[1].cve_id for m in members], advice=advice))
    items.sort(key=lambda i: (i.status != "affected", not i.in_cisa_kev, -(i.risk_score or 0), i.subject.lower()))
    assessed = max((a.assessed_at for a, _, _ in rows), default=None)
    inventory_at = db.scalar(select(InstalledSoftware.last_seen_at).where(InstalledSoftware.device_id == device.id)
                             .order_by(InstalledSoftware.last_seen_at.desc()).limit(1))
    return DeviceVulnerabilitiesOut(assessed_at=assessed, inventory_at=inventory_at, items=items)
