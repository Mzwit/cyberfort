"""Device vulnerability matcher (architecture doc §6, matching rules 1-5).

A CVE is stored for a device only when an installed product (or the OS) was identified, an
affected-product row for that vendor/product exists, and either the version comparison succeeded
(`affected`) or a specific reason prevents a decision (`needs_review`, with evidence).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import or_, select, tuple_
from sqlalchemy.orm import Session

from app.intel import cpe, products, risk, versions
from app.models import CveAffectedProduct, CveRecord, Device, InstalledSoftware, VulnerabilityAssessment

MATCHER_VERSION = "1.0.0"


@dataclass
class Candidate:
    cve_id: str
    software_id: object | None
    status: str
    evidence: dict
    patch_known: bool


def _platform_ok(row: CveAffectedProduct, device_platform: str) -> bool | None:
    """Honour 'running on' context: a Windows-only component CVE must not match on Android."""
    if row.target_platform is None:
        return True
    return row.target_platform == device_platform


def _range_desc(row: CveAffectedProduct) -> dict:
    return {k: v for k, v in {
        "exact": row.version_exact, "start_including": row.version_start_including,
        "start_excluding": row.version_start_excluding, "end_including": row.version_end_including,
        "end_excluding": row.version_end_excluding}.items() if v is not None}


def _evaluate(row: CveAffectedProduct, version: str | None, ident: products.Identity, platform: str,
              subject: str) -> tuple[str, dict] | None:
    ok = _platform_ok(row, platform)
    if ok is False:
        return None
    crit = cpe.parse(row.cpe23_criteria or "")
    if crit and ident.sw_edition is not None and crit.sw_edition not in ("*", "") and crit.sw_edition != ident.sw_edition:
        return None  # e.g. a Firefox ESR range must not match the rapid-release Firefox
    ev = {"subject": subject, "identified_as": f"{ident.vendor}:{ident.product}", "identification": ident.method,
          "criterion": row.cpe23_criteria, "range": _range_desc(row), "installed_version": version}
    if not version:
        return "needs_review", {**ev, "reason": "installed version unknown"}
    res = versions.in_range(version, exact=row.version_exact, start_incl=row.version_start_including,
                            start_excl=row.version_start_excluding, end_incl=row.version_end_including,
                            end_excl=row.version_end_excluding)
    if res is False:
        return None
    if res is None:
        has_bounds = any(_range_desc(row).values())
        reason = "version not comparable with criterion" if has_bounds else "criterion covers all versions (no fixed version recorded)"
        return "needs_review", {**ev, "reason": reason}
    if ident.method == "exact":
        return "needs_review", {**ev, "reason": "product identified by name equality only; confirm before acting"}
    return "affected", {**ev, "result": "version within affected range"}


_SOC_ALIASES = {"qti": "qualcomm", "qualcomm": "qualcomm", "qcom": "qualcomm", "mediatek": "mediatek", "mtk": "mediatek",
                "samsung": "samsung", "google": "google", "unisoc": "unisoc", "spreadtrum": "unisoc", "nvidia": "nvidia"}


def _soc_vendor(raw: str | None) -> str | None:
    """Build.SOC_MANUFACTURER (API 31+) values such as "QTI" or "Mediatek" -> bulletin vendor names."""
    return _SOC_ALIASES.get((raw or "").strip().lower()) if raw else None


def _android_candidates(db: Session, device: Device) -> list[Candidate]:
    state = device.security_state or {}
    spl = state.get("security_patch")
    major = (device.os_version or "").split(".")[0]
    if not spl or not major.isdigit():
        return []  # no patch level reported: nothing can be concluded
    soc = _soc_vendor(state.get("soc_manufacturer"))
    is_pixel = "pixel" in (state.get("model") or device.hostname or "").lower() and \
        (state.get("manufacturer") or device.hostname or "").lower().startswith("google")
    rows = db.scalars(select(CveAffectedProduct).where(CveAffectedProduct.ecosystem == "Android",
                                                       CveAffectedProduct.version_end_excluding > spl)).all()
    out: dict[str, Candidate] = {}
    for r in rows:
        ev = {"subject": "Android", "component": r.product, "android_version": major, "device_patch_level": spl,
              "fixed_in_patch_level": r.version_end_excluding, "advisory": (r.config_node or {}).get("advisory")}
        if r.vendor == "android":
            if r.product != "kernel" and r.version_exact != major:
                continue
            status = "affected"
        elif r.vendor == "pixel":
            if not is_pixel:
                continue
            status = "affected"
        else:
            if soc is None or r.vendor == "unknown_soc" or soc != r.vendor:
                continue  # chipset unknown or different vendor: never guess
            status = "affected"
        prev = out.get(r.cve_id)
        if prev is None or prev.evidence["fixed_in_patch_level"] < ev["fixed_in_patch_level"]:
            out[r.cve_id] = Candidate(r.cve_id, None, status, ev, True)
    return list(out.values())


_ARCH_ALIASES = {"x64": "x64", "amd64": "x64", "x86_64": "x64", "x86": "x86", "arm64": "arm64", "aarch64": "arm64"}


def candidates_for(db: Session, device: Device) -> list[Candidate]:
    platform = device.platform.code if device.platform else "windows"
    if platform == "android":
        return _android_candidates(db, device)

    idents: list[tuple[products.Identity, str | None, object | None, str]] = []
    os_ident = products.identify_windows(device.os_name, device.os_build)
    if os_ident:
        idents.append((os_ident, device.os_version, None, device.os_name))
    for sw in db.scalars(select(InstalledSoftware).where(InstalledSoftware.device_id == device.id)):
        i = products.identify_software(sw.name, sw.vendor, sw.cpe23, sw.normalized_vendor, sw.normalized_product)
        if i:
            idents.append((i, sw.version, sw.id, sw.name))
    if not idents:
        return []
    keys = {(i.vendor, i.product) for i, *_ in idents}
    rows_by_key: dict[tuple[str, str], list[CveAffectedProduct]] = defaultdict(list)
    arch = _ARCH_ALIASES.get((device.architecture or "").strip().lower())
    for r in db.scalars(select(CveAffectedProduct).where(
            or_(CveAffectedProduct.ecosystem.is_(None), CveAffectedProduct.ecosystem == "MSRC"),
            tuple_(CveAffectedProduct.vendor, CveAffectedProduct.product).in_(keys))):
        row_arch = (r.config_node or {}).get("arch") if r.ecosystem == "MSRC" else None
        if row_arch and arch and row_arch != arch:
            continue  # MSRC lists separate builds/KBs per architecture
        rows_by_key[(r.vendor, r.product)].append(r)

    found: dict[tuple[str, object], Candidate] = {}
    for ident, version, sw_id, subject in idents:
        for row in rows_by_key.get((ident.vendor, ident.product), []):
            res = _evaluate(row, version, ident, platform, subject)
            if res is None:
                continue
            status, ev = res
            if row.ecosystem == "MSRC":
                cn = row.config_node or {}
                ev = {**ev, "source": "MSRC", "fixed_build": row.version_end_excluding, "kb": cn.get("kb"),
                      "kb_url": cn.get("url"), "msrc_product": cn.get("product_name"), "release": cn.get("release")}
            key = (row.cve_id, sw_id)
            prev = found.get(key)
            if prev is not None and prev.status == status and ev.get("kb") and not prev.evidence.get("kb"):
                prev.evidence = {**prev.evidence, "kb": ev["kb"], "kb_url": ev.get("kb_url"),
                                 "fixed_build": ev.get("fixed_build"), "source": "NVD+MSRC"}
                continue
            if prev is None or (prev.status == "needs_review" and status == "affected"):
                patch_known = row.version_end_excluding is not None or row.version_end_including is not None
                found[key] = Candidate(row.cve_id, sw_id, status, ev, patch_known)
    return list(found.values())


def assess_device(db: Session, device: Device, criticality: float = 0.5) -> dict[str, int]:
    now = datetime.now(UTC)
    cands = candidates_for(db, device)
    cves = {c.cve_id: c for c in cands}
    records = {r.cve_id: r for r in db.scalars(select(CveRecord).where(CveRecord.cve_id.in_(list(cves))))} if cves else {}
    existing = {(a.cve_id, a.installed_software_id): a for a in db.scalars(
        select(VulnerabilityAssessment).where(VulnerabilityAssessment.device_id == device.id))}
    stats = {"affected": 0, "needs_review": 0, "resolved": 0}
    seen = set()
    for c in cands:
        rec = records.get(c.cve_id)
        if rec is None:
            continue
        score, factors = risk.score(cvss=rec.cvss_score, kev=rec.in_cisa_kev, epss_percentile=rec.epss_percentile,
                                    attack_vector=rec.attack_vector, criticality=criticality, patch_known=c.patch_known)
        key = (c.cve_id, c.software_id)
        seen.add(key)
        a = existing.get(key)
        if a is None:
            a = VulnerabilityAssessment(device_id=device.id, cve_id=c.cve_id, installed_software_id=c.software_id,
                                        status=c.status, match_evidence=c.evidence, matcher_version=MATCHER_VERSION)
            db.add(a)
        elif a.status in ("mitigated",):
            continue  # an operator's decision is not overwritten by re-matching
        a.status, a.match_evidence, a.risk_score, a.risk_factors = c.status, c.evidence, score, factors
        a.matcher_version, a.resolved_at, a.assessed_at = MATCHER_VERSION, None, now
        stats[c.status] += 1
    for key, a in existing.items():
        if key not in seen and a.status in ("affected", "needs_review"):
            a.status, a.resolved_at = "patched", now  # no longer matches: upgraded, patched or uninstalled
            a.match_evidence = {**(a.match_evidence or {}), "resolved_reason": "no longer matches current inventory/OS"}
            stats["resolved"] += 1
    db.flush()
    return stats
