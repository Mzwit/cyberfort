"""Android Security Bulletin data from the OSV `Android` ecosystem bulk export (all.zip).

Each OSV record lists the AOSP versions (e.g. "14", "15"), or "Kernel", or a vendor, plus the
security patch level (SPL) that fixes it. A device is affected only when its Android version is
listed (or the component is version-independent) AND its SPL is older than the fix.
"""
from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import dataclass

import httpx

from app.intel.sources.nvd import CVE_ID, FeedError

_SPL = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_AOSP = re.compile(r"^\d{1,2}(\.\d)?$")
MAX_ZIP = 200 * 1024 * 1024


@dataclass
class AndroidRow:
    cve_id: str
    component: str          # e.g. platform/frameworks/base, kernel, qualcomm
    vendor: str | None      # None for AOSP/kernel; qualcomm/mediatek/arm/..., pixel, or unknown_soc
    versions: list[str]     # AOSP majors; empty for kernel/vendor components (any Android version)
    spl: str                # fixing security patch level
    severity: str | None
    description: str
    published: str
    modified: str
    advisory: str | None


_CODENAMES = {"pi": "9", "qt": "10", "rvc": "11", "rvc-qpr": "11", "sc": "12", "sc-v2": "12L", "tm": "13",
              "udc": "14", "vic": "15", "baklava": "16"}
_SOC_HINTS = {"qualcomm": "qualcomm", "msm": "qualcomm", "mediatek": "mediatek", "mtk": "mediatek", "arm": "arm",
              "mali": "arm", "imagination": "imagination", "powervr": "imagination", "unisoc": "unisoc",
              "exynos": "samsung", "samsung": "samsung", "nvidia": "nvidia", "broadcom": "broadcom"}


def _classify(name: str, versions: list[str]) -> tuple[str, str | None, list[str]]:
    """Return (component, vendor, aosp_versions). vendor None means the AOSP platform or common kernel."""
    lower_versions = [v.lower() for v in versions]
    aosp = sorted({_CODENAMES.get(v.lower(), v) for v in versions if _AOSP.match(v) or v.lower() in _CODENAMES})
    clean = name.strip(":")
    if any("pixel" in v for v in lower_versions):
        return clean if clean and clean != "unknown" else "pixel", "pixel", []
    if "socversion" in lower_versions or "device specific" in lower_versions or "bootloader" in lower_versions:
        hint = clean.lower()
        vendor = next((v for k, v in _SOC_HINTS.items() if k in hint), None)
        return clean or "device", vendor or "unknown_soc", []
    if name.startswith(":linux_kernel:") or lower_versions == ["kernel"]:
        return "kernel", None, []
    return clean or "platform", None, aosp


def parse_record(rec: dict) -> list[AndroidRow]:
    cve = next((a for a in rec.get("aliases", []) if CVE_ID.match(a)), None)
    if cve is None:
        return []
    refs = [r["url"] for r in rec.get("references", []) if r.get("type") == "ADVISORY"]
    rows = []
    for af in rec.get("affected", []):
        if af.get("package", {}).get("ecosystem") != "Android":
            continue
        es = af.get("ecosystem_specific", {})
        spl = es.get("spl")
        if not spl or not _SPL.match(spl):
            continue
        component, vendor, aosp = _classify(af["package"].get("name", ""), af.get("versions", []))
        if vendor is None and component != "kernel" and not aosp:
            continue  # platform entry without a recognisable Android version: cannot be matched safely
        rows.append(AndroidRow(cve, component[:300], vendor, aosp, spl, (es.get("severity") or "").lower() or None,
                               rec.get("details", "")[:20000], rec.get("published", ""), rec.get("modified", ""),
                               refs[0] if refs else None))
    return rows


def parse_zip(data: bytes) -> list[AndroidRow]:
    if len(data) > MAX_ZIP:
        raise FeedError("OSV archive too large")
    rows: list[AndroidRow] = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if not info.filename.endswith(".json") or info.file_size > 5 * 1024 * 1024:
                continue
            rows.extend(parse_record(json.loads(z.read(info))))
    return rows


def fetch(url: str, client: httpx.Client | None = None) -> bytes:
    http = client or httpx.Client(timeout=300, follow_redirects=True)
    r = http.get(url)
    if r.status_code != 200:
        raise FeedError(f"OSV HTTP {r.status_code}")
    return r.content
