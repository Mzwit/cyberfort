"""FIRST EPSS scores (https://api.first.org/data/v1/epss), fetched only for CVEs we hold."""
from __future__ import annotations

import httpx

from app.intel.sources.nvd import CVE_ID, FeedError


def parse(doc: dict) -> dict[str, tuple[float, float]]:
    if doc.get("status") not in ("OK", None) or "data" not in doc:
        raise FeedError("unexpected EPSS response")
    out = {}
    for row in doc["data"]:
        cve = row.get("cve", "")
        if not CVE_ID.match(cve):
            continue
        e, p = float(row["epss"]), float(row["percentile"])
        if not (0 <= e <= 1 and 0 <= p <= 1):
            raise FeedError(f"EPSS out of range for {cve}")
        out[cve] = (e, p)
    return out


def fetch(url: str, cves: list[str], client: httpx.Client | None = None, batch: int = 100) -> dict[str, tuple[float, float]]:
    http = client or httpx.Client(timeout=60)
    scores: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cves), batch):
        chunk = cves[i:i + batch]
        r = http.get(url, params={"cve": ",".join(chunk)})
        if r.status_code != 200:
            raise FeedError(f"EPSS HTTP {r.status_code}")
        scores.update(parse(r.json()))
    return scores
