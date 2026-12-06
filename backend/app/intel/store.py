"""Persistence for intelligence data. NVD owns the CVE record fields; KEV/EPSS enrich them; OSV
Android rows live alongside NVD rows (ecosystem='Android') and never overwrite them."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy import bindparam, delete, select, update
from sqlalchemy.orm import Session

from app.intel.sources.kev import KevEntry
from app.intel.sources.nvd import CveData
from app.intel.sources.osv_android import AndroidRow
from app.models import CveAffectedProduct, CveRecord


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def _preload(db: Session, ids) -> dict[str, CveRecord]:
    """Loads the existing records for `ids` with one query per 1,000 ids. The hosted database can be an
    ocean away from the sync job, so a query per CVE made the first sync run for hours."""
    ids = list(dict.fromkeys(ids))
    found: dict[str, CveRecord] = {}
    for i in range(0, len(ids), 1000):
        for rec in db.scalars(select(CveRecord).where(CveRecord.cve_id.in_(ids[i:i + 1000]))):
            found[rec.cve_id] = rec
    return found


def upsert_nvd(db: Session, items: list[CveData], source_id: int | None) -> dict[str, int]:
    stats = {"inserted": 0, "updated": 0, "unchanged": 0, "rejected": 0}
    latest = {c.cve_id: c for c in items}  # a CVE seen twice in one batch: the later copy wins
    existing = _preload(db, latest)
    changed: list[CveData] = []
    for c in latest.values():
        h = _hash(dataclasses.asdict(c))
        rec = existing.get(c.cve_id)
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
            db.add(CveRecord(cve_id=c.cve_id, content_hash=h, source_id=source_id, in_cisa_kev=False, **fields))
            stats["inserted"] += 1
        else:
            for k, v in fields.items():
                setattr(rec, k, v)
            rec.content_hash, rec.source_id = h, source_id
            stats["updated"] += 1
        changed.append(c)
    db.flush()
    ids = [c.cve_id for c in changed]
    for i in range(0, len(ids), 1000):
        db.execute(delete(CveAffectedProduct).where(CveAffectedProduct.cve_id.in_(ids[i:i + 1000]),
                                                    CveAffectedProduct.ecosystem.is_(None)))
    db.add_all([CveAffectedProduct(cve_id=c.cve_id, ecosystem=None, **dataclasses.asdict(a))
                for c in changed for a in c.affected])
    db.flush()
    return stats


def apply_kev(db: Session, entries: list[KevEntry]) -> dict[str, int]:
    now = datetime.now(UTC)
    listed = {e.cve_id: e for e in entries}
    existing = _preload(db, listed)
    created = 0
    for e in listed.values():
        rec = existing.get(e.cve_id)
        if rec is None:  # NVD will fill details later; keep the KEV facts now
            rec = CveRecord(cve_id=e.cve_id, description=e.description or e.name, published_at=e.date_added,
                            last_modified_at=e.date_added, vuln_status="KEV only", content_hash="", in_cisa_kev=True)
            db.add(rec)
            created += 1
        rec.in_cisa_kev, rec.kev_date_added, rec.kev_due_date, rec.kev_ransomware_use = (
            True, e.date_added, e.due_date, e.ransomware_use)
    db.flush()
    # Entries removed from the catalog (rare, but CISA does remove mistakes).
    removed = db.execute(update(CveRecord).where(CveRecord.in_cisa_kev.is_(True), CveRecord.cve_id.not_in(list(listed)))
                         .values(in_cisa_kev=False)).rowcount
    db.flush()
    return {"kev_total": len(entries), "created": created, "delisted": removed or 0, "at": now.isoformat()}


def apply_epss(db: Session, scores: dict[str, tuple[float, float]]) -> int:
    if not scores:
        return 0
    known = set()
    ids = list(scores)
    for i in range(0, len(ids), 5000):
        known.update(db.scalars(select(CveRecord.cve_id).where(CveRecord.cve_id.in_(ids[i:i + 5000]))))
    rows = [{"k": cve, "e": e, "p": p} for cve, (e, p) in scores.items() if cve in known]
    t = CveRecord.__table__
    stmt = update(t).where(t.c.cve_id == bindparam("k")).values(epss_score=bindparam("e"), epss_percentile=bindparam("p"))
    db.flush()
    for i in range(0, len(rows), 2000):
        db.execute(stmt, rows[i:i + 2000])  # executemany: one batched round trip per chunk
    db.expire_all()  # a Core UPDATE bypasses the session: reload records it already holds
    return len(rows)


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
