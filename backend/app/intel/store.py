"""Persistence for intelligence data. NVD owns the CVE record fields; KEV/EPSS enrich them; OSV
Android rows live alongside NVD rows (ecosystem='Android') and never overwrite them."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.intel.sources.kev import KevEntry
from app.intel.sources.nvd import CveData
from app.intel.sources.osv_android import AndroidRow
from app.models import CveAffectedProduct, CveRecord


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def upsert_nvd(db: Session, items: list[CveData], source_id: int | None) -> dict[str, int]:
    stats = {"inserted": 0, "updated": 0, "unchanged": 0, "rejected": 0}
    for c in items:
        h = _hash(dataclasses.asdict(c))
        rec = db.get(CveRecord, c.cve_id)
        if c.vuln_status == "Rejected":
            if rec is not None:
                db.delete(rec)  # cascades to affected products and assessments
            stats["rejected"] += 1
            continue
        if rec is not None and rec.content_hash == h:
            stats["unchanged"] += 1
            continue
        fields = {k: getattr(c, k) for k in (
            "description", "published_at", "last_modified_at", "vuln_status", "cvss_version", "cvss_vector", "cvss_score",
            "severity", "attack_vector", "attack_complexity", "privileges_required", "user_interaction", "impact",
            "cwe_ids", "references")}
        if rec is None:
            rec = CveRecord(cve_id=c.cve_id, content_hash=h, source_id=source_id, in_cisa_kev=False, **fields)
            db.add(rec)
            stats["inserted"] += 1
        else:
            for k, v in fields.items():
                setattr(rec, k, v)
            rec.content_hash, rec.source_id = h, source_id
            stats["updated"] += 1
        db.flush()
        db.execute(delete(CveAffectedProduct).where(CveAffectedProduct.cve_id == c.cve_id,
                                                    CveAffectedProduct.ecosystem.is_(None)))
        db.add_all([CveAffectedProduct(cve_id=c.cve_id, ecosystem=None, **dataclasses.asdict(a)) for a in c.affected])
    db.flush()
    return stats


def apply_kev(db: Session, entries: list[KevEntry]) -> dict[str, int]:
    now = datetime.now(UTC)
    listed = {e.cve_id: e for e in entries}
    created = 0
    for e in entries:
        rec = db.get(CveRecord, e.cve_id)
        if rec is None:  # NVD will fill details later; keep the KEV facts now
            rec = CveRecord(cve_id=e.cve_id, description=e.description or e.name, published_at=e.date_added,
                            last_modified_at=e.date_added, vuln_status="KEV only", content_hash="", in_cisa_kev=True)
            db.add(rec)
            created += 1
        rec.in_cisa_kev, rec.kev_date_added, rec.kev_due_date, rec.kev_ransomware_use = (
            True, e.date_added, e.due_date, e.ransomware_use)
    # Entries removed from the catalog (rare, but CISA does remove mistakes).
    removed = db.execute(update(CveRecord).where(CveRecord.in_cisa_kev.is_(True), CveRecord.cve_id.not_in(list(listed)))
                         .values(in_cisa_kev=False)).rowcount
    db.flush()
    return {"kev_total": len(entries), "created": created, "delisted": removed or 0, "at": now.isoformat()}


def apply_epss(db: Session, scores: dict[str, tuple[float, float]]) -> int:
    n = 0
    for cve, (e, p) in scores.items():
        n += db.execute(update(CveRecord).where(CveRecord.cve_id == cve).values(epss_score=e, epss_percentile=p)).rowcount or 0
    db.flush()
    return n


def apply_android(db: Session, rows: list[AndroidRow], source_id: int | None) -> dict[str, int]:
    by_cve: dict[str, list[AndroidRow]] = defaultdict(list)
    for r in rows:
        by_cve[r.cve_id].append(r)
    created = 0
    for cve, rs in by_cve.items():
        rec = db.get(CveRecord, cve)
        if rec is None:
            first = rs[0]
            pub = datetime.fromisoformat((first.published or first.spl + "T00:00:00").replace("Z", "+00:00")[:25])
            pub = pub if pub.tzinfo else pub.replace(tzinfo=UTC)
            rec = CveRecord(cve_id=cve, description=first.description or f"Android Security Bulletin {first.spl}",
                            published_at=pub, last_modified_at=pub, vuln_status="OSV Android", content_hash="",
                            severity=first.severity, in_cisa_kev=False, source_id=source_id,
                            references=[first.advisory] if first.advisory else [])
            db.add(rec)
            created += 1
        db.flush()
        db.execute(delete(CveAffectedProduct).where(CveAffectedProduct.cve_id == cve, CveAffectedProduct.ecosystem == "Android"))
        for r in rs:
            for v in (r.versions or [None]):
                db.add(CveAffectedProduct(
                    cve_id=cve, ecosystem="Android", vendor=r.vendor or "android", product=r.component, vulnerable=True,
                    version_exact=v, version_end_excluding=r.spl, target_platform="android",
                    config_node={"severity": r.severity, "advisory": r.advisory}))
    db.flush()
    return {"cves": len(by_cve), "rows": len(rows), "created": created}


def cves_without_epss(db: Session, limit: int = 20000) -> list[str]:
    return list(db.scalars(select(CveRecord.cve_id).where(CveRecord.epss_score.is_(None)).limit(limit)))


def apply_msrc(db: Session, rows: list, source_id: int | None) -> dict[str, int]:
    """Stores MSRC fixed builds as Windows OS ranges (ecosystem 'MSRC'), replacing earlier MSRC rows
    for the same CVE. The range is bounded to the product's base build so a fix for one Windows
    release can never be compared against another release's build numbers."""
    by_cve: dict[str, list] = defaultdict(list)
    for r in rows:
        by_cve[r.cve_id].append(r)
    created = 0
    now = datetime.now(UTC)
    for cve, rs in by_cve.items():
        if db.get(CveRecord, cve) is None:
            first = rs[0]
            sev = (first.severity or "").upper()
            db.add(CveRecord(cve_id=cve, description=first.title or f"Microsoft security update {first.release}",
                             published_at=now, last_modified_at=now, vuln_status="MSRC", content_hash="",
                             severity=None, in_cisa_kev=False, source_id=source_id,
                             references=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"],
                             impact={"msrc_severity": sev} if sev else None))
            created += 1
        db.flush()
        db.execute(delete(CveAffectedProduct).where(CveAffectedProduct.cve_id == cve, CveAffectedProduct.ecosystem == "MSRC"))
        for r in rs:
            base = ".".join(r.fixed_build.split(".")[:3]) + ".0"
            db.add(CveAffectedProduct(
                cve_id=cve, ecosystem="MSRC", vendor="microsoft", product=r.product, vulnerable=True,
                version_start_including=base, version_end_excluding=r.fixed_build, target_platform="windows",
                config_node={"kb": r.kb, "url": r.url, "product_name": r.product_name, "arch": r.arch,
                             "release": r.release, "msrc_severity": r.severity}))
    db.flush()
    return {"cves": len(by_cve), "rows": len(rows), "created": created}
