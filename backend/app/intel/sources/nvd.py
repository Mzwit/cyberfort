"""NVD CVE API 2.0: incremental fetch and parsing.

Rate limits (NVD docs): 5 requests / 30 s without an API key, 50 with one; the lastMod window
may not exceed 120 days; resultsPerPage <= 2000.
"""
from __future__ import annotations

import logging
import random
import re
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx

log = logging.getLogger(__name__)
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_WINDOW = timedelta(days=120)


@dataclass
class AffectedRow:
    vendor: str
    product: str
    cpe23_criteria: str
    vulnerable: bool
    version_exact: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    target_platform: str | None = None
    config_node: dict | None = None


@dataclass
class CveData:
    cve_id: str
    description: str
    published_at: datetime
    last_modified_at: datetime
    vuln_status: str | None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    cvss_score: float | None = None
    severity: str | None = None
    attack_vector: str | None = None
    attack_complexity: str | None = None
    privileges_required: str | None = None
    user_interaction: str | None = None
    impact: dict | None = None
    cwe_ids: list = field(default_factory=list)
    references: list = field(default_factory=list)
    affected: list[AffectedRow] = field(default_factory=list)


class FeedError(Exception):
    pass


def _dt(s: str) -> datetime:
    d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _platform_from_cpe(criteria: str) -> str | None:
    c = criteria.lower()
    if ":microsoft:windows" in c:
        return "windows"
    if ":google:android" in c:
        return "android"
    return None


def parse_cve(item: dict) -> CveData:
    """Parse one `cve` object (API 2.0 `vulnerabilities[].cve`). Raises FeedError on invalid data."""
    from app.intel import cpe  # local import keeps module import light

    cid = item.get("id", "")
    if not CVE_ID.match(cid):
        raise FeedError(f"invalid CVE id {cid!r}")
    desc = next((d["value"] for d in item.get("descriptions", []) if d.get("lang") == "en"), "")
    published, modified = _dt(item["published"]), _dt(item["lastModified"])
    if published.year < 1999 or modified < published - timedelta(days=1):
        raise FeedError(f"{cid}: implausible dates")
    data = CveData(cid, desc[:20000], published, modified, item.get("vulnStatus"))

    metrics = item.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        c = m.get("cvssData", {})
        data.cvss_version = str(c.get("version", ""))[:8] or None
        data.cvss_vector = c.get("vectorString")
        data.cvss_score = c.get("baseScore")
        data.severity = (c.get("baseSeverity") or m.get("baseSeverity") or "").lower() or None
        data.attack_vector = (c.get("attackVector") or c.get("accessVector") or "").lower() or None
        data.attack_complexity = (c.get("attackComplexity") or c.get("accessComplexity") or "").lower() or None
        data.privileges_required = (c.get("privilegesRequired") or "").lower() or None
        data.user_interaction = (c.get("userInteraction") or "").lower() or None
        data.impact = {k: c.get(f"{k}Impact") for k in ("confidentiality", "integrity", "availability")}
        break

    data.cwe_ids = sorted({d["value"] for w in item.get("weaknesses", []) for d in w.get("description", [])
                           if d.get("value", "").startswith("CWE-")})
    data.references = [r["url"] for r in item.get("references", []) if "url" in r][:200]

    for conf in item.get("configurations", []):
        nodes = conf.get("nodes", [])
        operator = conf.get("operator", "OR")
        # "Running on/with" context: AND of a vulnerable node and a platform node.
        platform_criteria = [m["criteria"] for n in nodes for m in n.get("cpeMatch", []) if not m.get("vulnerable")]
        context = {"operator": operator, "platform": platform_criteria[:50]} if operator == "AND" and platform_criteria else None
        for node in nodes:
            for m in node.get("cpeMatch", []):
                parsed = cpe.parse(m.get("criteria", ""))
                if parsed is None or not m.get("vulnerable"):
                    continue
                exact = parsed.version if parsed.version not in ("*", "-", "") else None
                platform = _platform_from_cpe(m["criteria"])
                if context:
                    platform = platform or next((p for p in map(_platform_from_cpe, platform_criteria) if p), None)
                data.affected.append(AffectedRow(
                    vendor=parsed.vendor, product=parsed.product, cpe23_criteria=m["criteria"][:400], vulnerable=True,
                    version_exact=exact,
                    version_start_including=m.get("versionStartIncluding"),
                    version_start_excluding=m.get("versionStartExcluding"),
                    version_end_including=m.get("versionEndIncluding"),
                    version_end_excluding=m.get("versionEndExcluding"),
                    target_platform=platform, config_node=context,
                ))
    return data


class NvdClient:
    def __init__(self, base_url: str, api_key: str | None = None, client: httpx.Client | None = None,
                 sleep=time.sleep):
        self.base = base_url
        self.key = api_key
        self.http = client or httpx.Client(timeout=60, headers={"User-Agent": "cyberfort-intel/0.5"})
        self.sleep = sleep
        self.pause = 0.7 if api_key else 6.5

    def _get(self, params: dict) -> dict:
        headers = {"apiKey": self.key} if self.key else {}
        for attempt in range(6):
            r = self.http.get(self.base, params=params, headers=headers)
            if r.status_code == 200:
                return r.json()
            if r.status_code in (403, 429, 500, 502, 503, 504):
                delay = min(120, (2 ** attempt) * 6) + random.uniform(0, 3)  # noqa: S311 - jitter, not crypto
                log.warning("NVD %s, retrying in %.0fs", r.status_code, delay)
                self.sleep(delay)
                continue
            raise FeedError(f"NVD HTTP {r.status_code}: {r.text[:300]}")
        raise FeedError("NVD unavailable after retries")

    def modified_between(self, start: datetime, end: datetime, page_size: int = 2000) -> Iterator[dict]:
        """Yield raw `cve` objects modified in [start, end], splitting into <=120-day windows."""
        w_start = start
        while w_start < end:
            w_end = min(end, w_start + MAX_WINDOW)
            index, total = 0, None
            while total is None or index < total:
                page = self._get({
                    "lastModStartDate": w_start.isoformat(timespec="milliseconds"),
                    "lastModEndDate": w_end.isoformat(timespec="milliseconds"),
                    "startIndex": index, "resultsPerPage": page_size,
                })
                total = int(page.get("totalResults", 0))
                vulns = page.get("vulnerabilities", [])
                for v in vulns:
                    yield v["cve"]
                index += len(vulns)
                if not vulns:
                    break
                self.sleep(self.pause)
            w_start = w_end
