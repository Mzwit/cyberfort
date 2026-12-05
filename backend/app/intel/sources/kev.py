"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime

import httpx

from app.intel.sources.nvd import CVE_ID, FeedError


@dataclass
class KevEntry:
    cve_id: str
    vendor: str
    product: str
    name: str
    description: str
    date_added: datetime
    due_date: datetime | None
    ransomware_use: str | None


def _d(s: str | None) -> datetime | None:
    if not s:
        return None
    return datetime.combine(date.fromisoformat(s), datetime.min.time(), tzinfo=UTC)


def parse(doc: dict) -> tuple[str, list[KevEntry]]:
    if "vulnerabilities" not in doc or "catalogVersion" not in doc:
        raise FeedError("not a KEV catalog")
    out = []
    for v in doc["vulnerabilities"]:
        if not CVE_ID.match(v.get("cveID", "")):
            continue
        out.append(KevEntry(v["cveID"], v.get("vendorProject", ""), v.get("product", ""), v.get("vulnerabilityName", ""),
                            v.get("shortDescription", ""), _d(v["dateAdded"]), _d(v.get("dueDate")),
                            (v.get("knownRansomwareCampaignUse") or "")[:20] or None))
    if int(doc.get("count", len(out))) != len(doc["vulnerabilities"]):
        raise FeedError("KEV count does not match entries")
    return doc["catalogVersion"], out


def fetch(url: str, etag: str | None, client: httpx.Client | None = None) -> tuple[dict | None, str | None]:
    """Conditional GET. Returns (doc, etag); doc is None when unchanged (304)."""
    http = client or httpx.Client(timeout=60, follow_redirects=True)
    r = http.get(url, headers={"If-None-Match": etag} if etag else {})
    if r.status_code == 304:
        return None, etag
    if r.status_code != 200:
        raise FeedError(f"KEV HTTP {r.status_code}")
    return r.json(), r.headers.get("ETag")
