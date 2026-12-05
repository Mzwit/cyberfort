"""Microsoft Security Response Center security updates (CVRF v3.0 API, JSON).

For each CVE that affects a Windows client or server release, Microsoft publishes the remediation
(the KB article) and the exact OS build that contains the fix (`FixedBuild`). That lets the matcher
compare a device's reported build (e.g. 10.0.22631.4037) directly and tell the operator which KB to
install. Products that are not Windows OS releases (Office, .NET, Edge, ...) are skipped here; they
are matched from NVD by installed software instead.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from app.intel.sources.nvd import CVE_ID, FeedError

# Product type codes from the CVRF schema.
STATUS_KNOWN_AFFECTED = 3
REMEDIATION_VENDOR_FIX = 2
THREAT_IMPACT, THREAT_SEVERITY = 0, 3

_WIN = re.compile(r"^Windows (10|11) Version (\w+) for (x64|32-bit|ARM64)-based Systems$", re.I)
_WIN_NO_VERSION = re.compile(r"^Windows 10 for (x64|32-bit)-based Systems$", re.I)  # 1507 (LTSB 2015)
_SERVER = re.compile(r"^Windows Server (2008|2012|2016|2019|2022|2025)( R2)?(?: \(Server Core installation\))?$", re.I)
_SERVER_23H2 = re.compile(r"^Windows Server, version 23H2 \(Server Core installation\)$", re.I)
_BUILD = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_ARCH = {"x64": "x64", "32-bit": "x86", "arm64": "arm64"}


@dataclass(frozen=True)
class MsrcRow:
    cve_id: str
    title: str
    severity: str | None
    product: str  # CPE-style product used by products.identify_windows, e.g. windows_11_23h2
    product_name: str  # Microsoft's name, for evidence
    arch: str | None
    fixed_build: str
    kb: str | None
    url: str | None
    release: str  # document id, e.g. 2024-Aug


def map_product(name: str) -> tuple[str, str | None] | None:
    """Microsoft product name -> (product key, architecture). None for anything that is not a Windows OS release."""
    n = name.strip()
    if m := _WIN.match(n):
        return f"windows_{m.group(1)}_{m.group(2).lower()}", _ARCH[m.group(3).lower()]
    if m := _WIN_NO_VERSION.match(n):
        return "windows_10_1507", _ARCH[m.group(1).lower()]
    if m := _SERVER.match(n):
        return f"windows_server_{m.group(1)}" + ("_r2" if m.group(2) else ""), "x64"
    if _SERVER_23H2.match(n):
        return "windows_server_23h2", "x64"
    return None


def _val(x) -> str:
    return (x or {}).get("Value", "") if isinstance(x, dict) else str(x or "")


def parse_cvrf(doc: dict) -> list[MsrcRow]:
    try:
        release = _val(doc["DocumentTracking"]["Identification"]["ID"])
        names = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
        vulns = doc.get("Vulnerability") or []
    except (KeyError, TypeError) as e:
        raise FeedError(f"not a CVRF document: missing {e}") from e
    out: list[MsrcRow] = []
    for v in vulns:
        cve = v.get("CVE", "")
        if not CVE_ID.match(cve):
            continue
        affected = {pid for st in v.get("ProductStatuses") or [] if st.get("Type") == STATUS_KNOWN_AFFECTED
                    for pid in st.get("ProductID") or []}
        sev_by_pid: dict[str, str] = {}
        for t in v.get("Threats") or []:
            if t.get("Type") == THREAT_SEVERITY:
                for pid in t.get("ProductID") or []:
                    sev_by_pid[pid] = _val(t.get("Description"))
        # Several vendor fixes can be listed for one product (a revised CVE can add a later cumulative
        # update, listed first). The *lowest* fixed build is the first one containing the fix, so keep it.
        best: dict[tuple[str, str | None], MsrcRow] = {}
        for r in v.get("Remediations") or []:
            build = (r.get("FixedBuild") or "").strip()
            if r.get("Type") != REMEDIATION_VENDOR_FIX or not _BUILD.match(build):
                continue
            kb = _val(r.get("Description")).strip()
            for pid in r.get("ProductID") or []:
                if affected and pid not in affected:
                    continue
                mapped = map_product(names.get(pid, ""))
                if mapped is None:
                    continue
                product, arch = mapped
                prev = best.get((product, arch))
                if prev is not None and _build_key(prev.fixed_build) <= _build_key(build):
                    continue
                best[(product, arch)] = MsrcRow(cve, _val(v.get("Title")), (sev_by_pid.get(pid) or None), product,
                                                names[pid], arch, build, kb if kb.isdigit() else None, r.get("URL"),
                                                release)
        out.extend(best.values())
    return out


def _build_key(build: str) -> tuple[int, ...]:
    return tuple(int(x) for x in build.split("."))


class MsrcClient:
    def __init__(self, base_url: str, http: httpx.Client | None = None):
        self.base = base_url.rstrip("/")
        self.http = http or httpx.Client(timeout=120, follow_redirects=True, headers={"Accept": "application/json"})

    def releases(self) -> list[dict]:
        """[{ID: '2024-Aug', CurrentReleaseDate: ..., CvrfUrl: ...}, ...]"""
        r = self.http.get(f"{self.base}/updates")
        if r.status_code != 200:
            raise FeedError(f"MSRC updates HTTP {r.status_code}")
        return r.json().get("value", [])

    def document(self, release_id: str) -> dict:
        if not re.fullmatch(r"\d{4}-[A-Z][a-z]{2}", release_id):
            raise FeedError(f"unexpected release id {release_id!r}")
        r = self.http.get(f"{self.base}/document/{release_id}")
        if r.status_code != 200:
            raise FeedError(f"MSRC document {release_id} HTTP {r.status_code}")
        return r.json()


def changed_releases(releases: list[dict], since: datetime | None, initial: int = 3) -> list[str]:
    """Releases updated after `since` (MSRC revises documents), or the newest `initial` on first run."""
    def when(r):
        return datetime.fromisoformat(r["CurrentReleaseDate"].replace("Z", "+00:00"))
    rs = sorted((r for r in releases if r.get("ID") and r.get("CurrentReleaseDate")), key=when)
    if since is None:
        return [r["ID"] for r in rs[-initial:]]
    since = since if since.tzinfo else since.replace(tzinfo=UTC)
    return [r["ID"] for r in rs if when(r) > since]
