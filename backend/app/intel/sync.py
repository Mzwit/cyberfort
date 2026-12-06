"""Feed synchronisation jobs. Each job records its cursor, success time and last error on the
threat_intelligence_sources row, and audit-logs the outcome."""
from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.intel import matcher, store
from app.intel.sources import epss, kev, msrc, nvd, osv_android
from app.models import Device, ThreatIntelligenceSource
from app.services import audit

log = logging.getLogger(__name__)


def _source(db: Session, kind: str, name_prefix: str | None = None) -> ThreatIntelligenceSource:
    q = select(ThreatIntelligenceSource).where(ThreatIntelligenceSource.kind == kind)
    if name_prefix:
        q = q.where(ThreatIntelligenceSource.name.startswith(name_prefix))
    src = db.scalars(q).first()
    if src is None:
        raise LookupError(f"intelligence source {kind}/{name_prefix} is not configured")
    return src


def _run(db: Session, src: ThreatIntelligenceSource, job: Callable[[], dict]) -> dict:
    if not src.enabled:
        return {"skipped": "source disabled"}
    src.last_sync_started_at = datetime.now(UTC)
    db.commit()
    try:
        result = job()
    except Exception as e:  # noqa: BLE001 - record any feed failure, keep the previous cursor
        db.rollback()
        src = db.merge(src)
        src.last_error = f"{type(e).__name__}: {e}"[:2000]
        audit.record(db, action="intel.sync_failed", actor_type="system", target_type="intel_source",
                     target_id=str(src.id), details={"error": src.last_error})
        db.commit()
        log.exception("sync of %s failed", src.name)
        raise
    src.last_success_at, src.last_error = datetime.now(UTC), None
    audit.record(db, action="intel.synced", actor_type="system", target_type="intel_source", target_id=str(src.id),
                 details=result)
    db.commit()
    return result


def sync_nvd(db: Session, settings: Settings, client: nvd.NvdClient | None = None, now: datetime | None = None) -> dict:
    src = _source(db, "cve")

    def job():
        end = now or datetime.now(UTC)
        cursor = (src.sync_cursor or {}).get("last_mod_end")
        start = datetime.fromisoformat(cursor) if cursor else end - timedelta(days=settings.nvd_initial_backfill_days)
        c = client or nvd.NvdClient(src.url, settings.nvd_api_key)
        totals = {"inserted": 0, "updated": 0, "unchanged": 0, "rejected": 0, "invalid": 0}
        # Work in windows of at most 30 days and save the cursor after each one, so a run that is cut
        # short (a CI time limit, a dropped connection) resumes where it stopped instead of starting over.
        w_start = start
        while w_start < end:
            w_end = min(end, w_start + timedelta(days=30))
            batch: list[nvd.CveData] = []
            for raw in c.modified_between(w_start, w_end):
                try:
                    batch.append(nvd.parse_cve(raw))
                except (nvd.FeedError, KeyError, ValueError) as e:
                    totals["invalid"] += 1
                    log.warning("skipping invalid NVD item: %s", e)
                if len(batch) >= 2000:
                    for k, v in store.upsert_nvd(db, batch, src.id).items():
                        totals[k] += v
                    batch.clear()
                    db.commit()
            for k, v in store.upsert_nvd(db, batch, src.id).items():
                totals[k] += v
            src.sync_cursor = {"last_mod_end": w_end.isoformat()}  # advanced only after the whole window
            db.commit()
            w_start = w_end
        return {**totals, "window_start": start.isoformat(), "window_end": end.isoformat()}

    return _run(db, src, job)


def sync_kev(db: Session, settings: Settings, fetcher=kev.fetch) -> dict:
    src = _source(db, "kev")

    def job():
        doc, etag = fetcher(src.url, (src.sync_cursor or {}).get("etag"))
        if doc is None:
            return {"unchanged": True}
        version, entries = kev.parse(doc)
        result = store.apply_kev(db, entries)
        src.sync_cursor = {"etag": etag, "catalog_version": version}
        return {**result, "catalog_version": version}

    return _run(db, src, job)


def sync_epss(db: Session, settings: Settings, fetcher=epss.fetch, refresh_all: bool = False) -> dict:
    src = _source(db, "epss")

    def job():
        from app.models import CveRecord
        cves = list(db.scalars(select(CveRecord.cve_id))) if refresh_all else store.cves_without_epss(db)
        scores = fetcher(src.url, cves) if cves else {}
        updated = store.apply_epss(db, scores)
        src.sync_cursor = {"last_run": datetime.now(UTC).isoformat()}
        return {"requested": len(cves), "updated": updated}

    return _run(db, src, job)


def sync_android(db: Session, settings: Settings, fetcher=osv_android.fetch) -> dict:
    src = _source(db, "vendor_advisory", "Android")

    def job():
        rows = osv_android.parse_zip(fetcher(settings.osv_android_url))
        result = store.apply_android(db, rows, src.id)
        src.sync_cursor = {"last_run": datetime.now(UTC).isoformat(), "rows": len(rows)}
        return result

    return _run(db, src, job)


def sync_msrc(db: Session, settings: Settings, client: msrc.MsrcClient | None = None) -> dict:
    """Fetches every MSRC release document revised since the last successful run (MSRC re-issues
    documents when it adds products or fixes), or the newest three releases on the first run."""
    src = _source(db, "vendor_advisory", "MSRC")

    def job():
        c = client or msrc.MsrcClient(src.url)
        cursor = (src.sync_cursor or {}).get("max_release_date")
        releases = c.releases()
        ids = msrc.changed_releases(releases, datetime.fromisoformat(cursor) if cursor else None)
        totals = {"releases": 0, "cves": 0, "rows": 0, "created": 0}
        for rid in ids:
            res = store.apply_msrc(db, msrc.parse_cvrf(c.document(rid)), src.id)
            totals["releases"] += 1
            for k in ("cves", "rows", "created"):
                totals[k] += res[k]
        dates = [r["CurrentReleaseDate"] for r in releases if r.get("CurrentReleaseDate")]
        newest = max((datetime.fromisoformat(d.replace("Z", "+00:00")) for d in dates), default=None)
        src.sync_cursor = {"max_release_date": (newest or datetime.now(UTC)).isoformat(), "last_ids": ids}
        return totals

    return _run(db, src, job)


def match_all(db: Session, settings: Settings) -> dict:
    totals = {"devices": 0, "affected": 0, "needs_review": 0, "resolved": 0}
    for d in db.scalars(select(Device).where(Device.status == "active")):
        s = matcher.assess_device(db, d, settings.intel_default_device_criticality)
        totals["devices"] += 1
        for k, v in s.items():
            totals[k] += v
        db.commit()
    return totals
