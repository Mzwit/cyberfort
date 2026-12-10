"""Phase 5: feed parsing (real NVD / KEV / OSV records), matching, risk, sync jobs, API, signed content."""
import base64
import hashlib
import io
import json
import uuid
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.core.config import get_settings
from app.intel import content, cpe, matcher, products, risk, store, sync, versions
from app.intel.sources import epss, kev, nvd, osv_android
from app.models import (
    CveAffectedProduct,
    CveRecord,
    Device,
    ThreatIntelligenceSource,
    VulnerabilityAssessment,
)
from tests.conftest import enroll_device, make_user

FX = Path(__file__).parent / "fixtures" / "intel"


def nvd_item(cve: str) -> dict:
    return json.loads((FX / f"{cve}.nvd.json").read_text())


def load_nvd(db, *cves):
    store.upsert_nvd(db, [nvd.parse_cve(nvd_item(c)) for c in cves], None)
    db.commit()


def android_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for rec in json.loads((FX / "osv-android-subset.json").read_text()):
            z.writestr(f"{rec['id']}.json", json.dumps(rec))
    return buf.getvalue()


# ---------- pure logic ----------
def test_version_comparison_is_scheme_aware_and_refuses_to_guess():
    assert versions.compare("10.0.19045.4651", "10.0.19045.4780") == -1
    assert versions.compare("117.0", "117.0.1") == -1
    assert versions.compare("1.2", "1.2.0.0") == 0
    assert versions.compare("2.0.0-rc1", "2.0.0") == -1
    assert versions.compare("2.0.0-beta2", "2.0.0-rc1") == -1
    assert versions.compare("1.0 build 5", "1.0") == 1
    assert versions.compare("2021.1 (x64)", "2021.1") is None
    assert versions.compare("abc", "1.0") is None
    assert versions.in_range("5.6.0", exact="5.6.0") is True
    assert versions.in_range("115.1.5", start_incl="115.1.0", end_excl="115.2.1") is True
    assert versions.in_range("115.2.1", start_incl="115.1.0", end_excl="115.2.1") is False
    assert versions.in_range("1.0") is None  # "all versions" needs review, never an automatic verdict


def test_cpe_parsing_handles_escapes():
    c = cpe.parse(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.1:*:*:*:*:*:*:*")
    assert (c.vendor, c.product, c.version) == ("notepad-plus-plus", "notepad++", "8.1")
    assert cpe.parse("cpe:2.3:a:too:few") is None
    assert cpe.parse("cpe:/a:old:format") is None


def test_product_identification():
    i = products.identify_software("Mozilla Firefox (x64 en-US)", "Mozilla", None)
    assert (i.vendor, i.product, i.method, i.sw_edition) == ("mozilla", "firefox", "curated", "-")
    assert products.identify_software("Mozilla Firefox ESR (x64 en-US)", "Mozilla", None).sw_edition == "esr"
    assert products.identify_software("Something", None, "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*").method == "cpe"
    e = products.identify_software("log4j", "Apache", None, "apache", "log4j")
    assert (e.vendor, e.product, e.method) == ("apache", "log4j", "exact")
    assert products.identify_software("Tool", None, None) is None
    assert products.identify_windows("Windows 10 Pro", "22H2").product == "windows_10_22h2"
    assert products.identify_windows("Windows 11 Home", "24H2").product == "windows_11_24h2"
    assert products.identify_windows("Windows Server 2022 Standard", None).product == "windows_server_2022"
    assert products.identify_windows("Windows 10 Pro", None) is None


def test_risk_score_is_explainable_and_prioritises_kev():
    s_kev, f = risk.score(cvss=7.5, kev=True, epss_percentile=0.9, attack_vector="network")
    s_plain, _ = risk.score(cvss=7.5, kev=False, epss_percentile=0.9, attack_vector="network")
    s_local, _ = risk.score(cvss=7.5, kev=False, epss_percentile=0.9, attack_vector="local")
    assert s_kev > s_plain > s_local
    assert set(f["factors"]) == set(risk.WEIGHTS) and 0 <= s_kev <= 100
    _, unknown = risk.score(cvss=None, kev=False, epss_percentile=None, attack_vector=None)
    assert unknown["notes"] == ["cvss_unknown", "epss_unknown"]


# ---------- feed parsers on real records ----------
def test_nvd_parser_on_real_records():
    win = nvd.parse_cve(nvd_item("CVE-2024-38063"))
    assert win.cvss_score == 9.8 and win.severity == "critical" and win.attack_vector == "network"
    w = {a.product: a for a in win.affected}
    assert w["windows_10_22h2"].version_end_excluding == "10.0.19045.4780"
    assert w["windows_10_22h2"].target_platform == "windows"
    xz = nvd.parse_cve(nvd_item("CVE-2024-3094"))
    assert {a.version_exact for a in xz.affected if a.product == "xz"} >= {"5.6.0", "5.6.1"}
    webp = nvd.parse_cve(nvd_item("CVE-2023-4863"))
    esr = [a for a in webp.affected if a.product == "firefox" and ":esr:" in a.cpe23_criteria]
    assert esr and "CWE-787" in webp.cwe_ids
    with pytest.raises(nvd.FeedError):
        nvd.parse_cve({**nvd_item("CVE-2024-3094"), "id": "CVE-24-1"})


def test_kev_epss_and_osv_parsers():
    version, entries = kev.parse(json.loads((FX / "kev-subset.json").read_text()))
    assert {"CVE-2021-44228", "CVE-2023-4863"} <= {e.cve_id for e in entries} and version
    with pytest.raises(nvd.FeedError):
        kev.parse({"vulnerabilities": []})
    scores = epss.parse({"status": "OK", "data": [{"cve": "CVE-2021-44228", "epss": "0.94", "percentile": "0.99"}]})
    assert scores == {"CVE-2021-44228": (0.94, 0.99)}
    with pytest.raises(nvd.FeedError):
        epss.parse({"status": "OK", "data": [{"cve": "CVE-2021-44228", "epss": "4", "percentile": "0.99"}]})
    rows = osv_android.parse_zip(android_zip())
    by = {(r.cve_id, r.component, r.vendor): r for r in rows}
    plat = [r for r in rows if r.cve_id == "CVE-2026-28597" and r.component == "platform/frameworks/base"]
    assert {r.spl for r in plat} == {"2026-11-01"}
    assert {"14", "15", "16"} <= {v for r in plat for v in r.versions}  # "16-qpr2" style branches are ignored
    assert ("CVE-2026-23184", "kernel", None) in by
    assert any(r.vendor == "qualcomm" for r in rows if r.cve_id == "CVE-2026-57554")
    assert any(r.vendor == "pixel" for r in rows if r.cve_id == "CVE-2026-59048")


# ---------- matching against real data ----------
def _windows_device(db, client, owner, os_name, os_version, display):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "0.5.0", "os_version": os_version,
                                                                          "os_build": display})
    assert r.status_code == 200
    d = db.get(Device, dev["device_id"])
    d.os_name = os_name
    db.commit()
    return dev, d


def test_windows_os_and_software_matching(client, owner, db):
    load_nvd(db, "CVE-2024-38063", "CVE-2023-4863", "CVE-2021-44228", "CVE-2024-3094")
    vuln_dev, d1 = _windows_device(db, client, owner, "Windows 10 Pro", "10.0.19045.4651", "22H2")
    patched_dev, d2 = _windows_device(db, client, owner, "Windows 10 Pro", "10.0.19045.4780", "22H2")
    now = datetime.now(UTC).isoformat()
    inv = {"collected_at": now, "items": [
        {"name": "Mozilla Firefox (x64 en-US)", "vendor": "Mozilla", "version": "117.0"},
        {"name": "Google Chrome", "vendor": "Google LLC", "version": "116.0.5845.188"},
        {"name": "log4j", "vendor": "Apache", "version": "2.14.1"},
        {"name": "Mozilla Firefox ESR", "vendor": "Mozilla", "version": "115.3.0"},
    ]}
    assert client.put("/api/v1/agent/inventory", headers=vuln_dev["h"], json=inv).status_code == 200

    matcher.assess_device(db, d1)
    s2 = matcher.assess_device(db, d2)
    db.commit()
    found = {(a.cve_id, a.status, (a.match_evidence or {}).get("subject"))
             for a in db.scalars(select(VulnerabilityAssessment).where(VulnerabilityAssessment.device_id == d1.id))}
    assert ("CVE-2024-38063", "affected", "Windows 10 Pro") in found          # OS build below the fix
    assert ("CVE-2023-4863", "affected", "Mozilla Firefox (x64 en-US)") in found  # 117.0 < 117.0.1
    assert any(c == "CVE-2021-44228" and st == "needs_review" for c, st, _ in found)  # name-equality only
    assert not any(s == "Google Chrome" for *_, s in found)                     # 116.0.5845.188 is fixed
    assert not any(s == "Mozilla Firefox ESR" for *_, s in found)               # 115.3.0 is outside the ESR range
    assert s2 == {"affected": 0, "needs_review": 0, "resolved": 0}               # patched build: nothing stored
    a = db.scalars(select(VulnerabilityAssessment).where(VulnerabilityAssessment.cve_id == "CVE-2024-38063")).one()
    assert a.match_evidence["range"]["end_excluding"] == "10.0.19045.4780"
    assert a.match_evidence["installed_version"] == "10.0.19045.4651"
    assert a.risk_factors["factors"]["cvss"] == pytest.approx(0.98)

    # Patch the OS: the finding resolves on the next run.
    client.post("/api/v1/agent/heartbeat", headers=vuln_dev["h"], json={"agent_version": "0.5.0",
                                                                           "os_version": "10.0.19045.4894", "os_build": "22H2"})
    db.expire_all()
    stats = matcher.assess_device(db, db.get(Device, d1.id))
    db.commit()
    assert stats["resolved"] >= 1
    db.refresh(a)
    assert a.status == "patched" and a.resolved_at is not None


def test_platform_context_blocks_cross_platform_matches(client, owner, db):
    load_nvd(db, "CVE-2024-38063")
    dev = enroll_device(client, owner["h"], platform="android")
    d = db.get(Device, dev["device_id"])
    d.os_name, d.os_build = "Windows 10 Pro", "22H2"  # nonsense data from a hostile agent
    db.commit()
    assert matcher.assess_device(db, d) == {"affected": 0, "needs_review": 0, "resolved": 0}


def test_android_bulletin_matching(client, owner, db):
    store.apply_android(db, osv_android.parse_zip(android_zip()), None)
    db.commit()
    dev = enroll_device(client, owner["h"], platform="android")

    def beat(spl, soc=None, maker="samsung", model="SM-S921B", version="16"):
        p = {"security_patch": spl, "manufacturer": maker, "model": model}
        if soc:
            p["soc_manufacturer"] = soc
        r = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "0.5.0", "os_version": version,
                                                                              "protection": p})
        assert r.status_code == 200, r.text
        db.expire_all()
        d = db.get(Device, dev["device_id"])
        matcher.assess_device(db, d)
        db.commit()
        return {a.cve_id for a in db.scalars(select(VulnerabilityAssessment).where(
            VulnerabilityAssessment.device_id == d.id, VulnerabilityAssessment.status == "affected"))}

    old = beat("2026-10-01")
    assert {"CVE-2026-28597", "CVE-2026-58836", "CVE-2026-23184"} <= old   # platform (Android 16) + kernel
    assert "CVE-2026-57554" not in old       # Qualcomm CVE: chipset unknown, never guessed
    assert "CVE-2026-59048" not in old       # Pixel-only CVE on a Samsung phone
    assert "CVE-2025-48621" not in old       # fixed in 2025-12-01, device is newer
    assert "CVE-2026-57554" in beat("2026-10-01", soc="QTI")
    assert "CVE-2026-57554" not in beat("2026-10-01", soc="Mediatek")
    assert "CVE-2026-59048" in beat("2026-10-01", maker="Google", model="Pixel 9")
    assert beat("2026-11-05", soc="QTI") == set()   # fully patched: everything resolves
    assert "CVE-2026-58836" not in beat("2026-10-01", version="14")  # not listed for Android 14


# ---------- sync jobs with injected fetchers ----------
def test_sync_jobs_record_state_and_audit(client, owner, db):
    src = db.scalars(select(ThreatIntelligenceSource).where(ThreatIntelligenceSource.kind == "kev")).one()
    src.sync_cursor = None
    db.commit()
    doc = json.loads((FX / "kev-subset.json").read_text())
    r = sync.sync_kev(db, get_settings(), fetcher=lambda url, etag: (doc, '"etag-1"'))
    assert r["kev_total"] == len(doc["vulnerabilities"])
    assert db.get(CveRecord, "CVE-2021-44228").in_cisa_kev is True
    assert sync.sync_kev(db, get_settings(), fetcher=lambda url, etag: (None, etag)) == {"unchanged": True}
    db.refresh(src)
    assert src.sync_cursor["etag"] == '"etag-1"' and src.last_error is None

    def boom(url, etag):
        raise kev.FeedError("HTTP 503")
    with pytest.raises(kev.FeedError):
        sync.sync_kev(db, get_settings(), fetcher=boom)
    db.expire_all()
    src = db.get(ThreatIntelligenceSource, src.id)
    assert "503" in src.last_error and src.sync_cursor["etag"] == '"etag-1"'  # cursor kept on failure

    load_nvd(db, "CVE-2021-44228")
    rec = db.get(CveRecord, "CVE-2021-44228")
    assert rec.in_cisa_kev is True and rec.cvss_score == 10.0  # NVD update did not clobber KEV enrichment
    r = sync.sync_epss(db, get_settings(), fetcher=lambda url, cves: dict.fromkeys(cves, (0.5, 0.75)))
    assert r["updated"] >= 1 and db.get(CveRecord, "CVE-2021-44228").epss_percentile == 0.75


def test_nvd_sync_pages_windows_and_skips_invalid(db):
    src = db.scalars(select(ThreatIntelligenceSource).where(ThreatIntelligenceSource.kind == "cve")).one()
    src.sync_cursor = None
    db.commit()
    calls = []

    class FakeHttp:
        def get(self, url, params, headers):
            calls.append(params)
            items = [{"cve": nvd_item("CVE-2024-3094")}, {"cve": {"id": "bogus"}}] if params["startIndex"] == 0 else []

            class R:
                status_code = 200
                text = ""

                def json(self_inner):
                    return {"totalResults": 2, "vulnerabilities": items}
            return R()

    end = datetime(2026, 12, 1, tzinfo=UTC)
    client = nvd.NvdClient("https://nvd.invalid", None, client=FakeHttp(), sleep=lambda s: None)
    get_settings().nvd_initial_backfill_days = 200  # forces seven <=30-day windows, each saved as it completes
    try:
        r = sync.sync_nvd(db, get_settings(), client=client, now=end)
    finally:
        get_settings().nvd_initial_backfill_days = 120
    assert r["inserted"] == 1 and r["unchanged"] == 6 and r["invalid"] == 7  # fake returns the same page per window
    assert len({c["lastModStartDate"] for c in calls}) == 7
    assert all(datetime.fromisoformat(c["lastModEndDate"]) - datetime.fromisoformat(c["lastModStartDate"])
               <= timedelta(days=30) for c in calls)
    db.refresh(src)
    assert src.sync_cursor["last_mod_end"] == end.isoformat()


def test_rejected_cves_are_removed(db):
    load_nvd(db, "CVE-2024-3094")
    item = {**nvd_item("CVE-2024-3094"), "vulnStatus": "Rejected"}
    assert store.upsert_nvd(db, [nvd.parse_cve(item)], None)["rejected"] == 1
    db.commit()
    assert db.get(CveRecord, "CVE-2024-3094") is None
    assert not db.scalars(select(CveAffectedProduct).where(CveAffectedProduct.cve_id == "CVE-2024-3094")).all()


# ---------- API ----------
def test_vulnerability_api_rbac_and_org_isolation(client, owner, db):
    load_nvd(db, "CVE-2024-38063")
    dev, d = _windows_device(db, client, owner, "Windows 11 Pro", "10.0.26100.1000", "24H2")
    matcher.assess_device(db, d)
    db.commit()
    r = client.get("/api/v1/vulnerabilities", headers=owner["h"])
    assert r.status_code == 200 and [v["cve_id"] for v in r.json()] == ["CVE-2024-38063"]
    v = r.json()[0]
    assert v["hostname"] == "WS-0001" and v["match_evidence"]["identified_as"] == "microsoft:windows_11_24h2"
    assert client.get("/api/v1/cves/cve-2024-38063", headers=owner["h"]).json()["cvss_score"] == 9.8
    viewer = make_user(client, owner["h"], "viewer")
    assert client.patch(f"/api/v1/vulnerabilities/{v['id']}", headers=viewer,
                        json={"status": "mitigated", "note": "IPv6 disabled by GPO"}).status_code == 403
    r = client.patch(f"/api/v1/vulnerabilities/{v['id']}", headers=owner["h"],
                     json={"status": "mitigated", "note": "IPv6 disabled by GPO"})
    assert r.status_code == 200 and r.json()["status"] == "mitigated"
    matcher.assess_device(db, db.get(Device, d.id))  # operator decision survives re-matching
    db.commit()
    assert client.get("/api/v1/vulnerabilities?status=mitigated", headers=owner["h"]).json()[0]["status"] == "mitigated"
    from tests.conftest import bearer, register
    _, other = register(client, org="Other Org")
    assert client.get("/api/v1/vulnerabilities", headers=bearer(other["access_token"])).json() == []
    assert client.patch(f"/api/v1/vulnerabilities/{v['id']}", headers=bearer(other["access_token"]),
                        json={"status": "mitigated", "note": "nope"}).status_code == 404
    assert client.get("/api/v1/intel/sources", headers=owner["h"]).status_code == 200


# ---------- signed content ----------
def _sign(priv: Ed25519PrivateKey, key_id: str, component: str, version: int, content_str: str,
          expires: datetime | None = None, channel: str = "stable") -> bytes:
    manifest = {"component": component, "channel": channel, "version": version,
                "created_at": datetime.now(UTC).isoformat(),
                "expires_at": (expires or datetime.now(UTC) + timedelta(days=30)).isoformat(),
                "content_sha256": hashlib.sha256(content_str.encode()).hexdigest()}
    payload = json.dumps({"manifest": manifest, "content": content_str}).encode()
    sig = priv.sign(content.DOMAIN + payload)
    return json.dumps({"format": 1, "key_id": key_id, "payload": base64.b64encode(payload).decode(),
                       "signature": base64.b64encode(sig).decode()}).encode()


def test_content_publish_verifies_signatures_and_versions(client, owner, db):
    priv = Ed25519PrivateKey.generate()
    keys = {"k1": priv.public_key().public_bytes_raw().hex()}
    pkg = content.verify(_sign(priv, "k1", "signatures", 3, '{"entries":[]}'), keys)
    row = content.register(db, pkg, "https://cdn.example/sig-3.pkg", None, 100)
    db.commit()
    with pytest.raises(content.PackageRejected, match="anti-rollback"):
        content.register(db, content.verify(_sign(priv, "k1", "signatures", 3, '{"entries":[]}'), keys),
                         "https://cdn.example/x", None, 100)
    with pytest.raises(content.PackageRejected, match="unknown signing key"):
        content.verify(_sign(priv, "k2", "signatures", 4, "{}"), keys)
    other = Ed25519PrivateKey.generate()
    with pytest.raises(content.PackageRejected, match="signature"):
        content.verify(_sign(other, "k1", "signatures", 4, "{}"), keys)
    with pytest.raises(content.PackageRejected, match="expired"):
        content.verify(_sign(priv, "k1", "signatures", 4, "{}", expires=datetime.now(UTC) - timedelta(seconds=1)), keys)
    with pytest.raises(content.PackageRejected, match="https"):
        content.register(db, content.verify(_sign(priv, "k1", "yara", 1, "rule x {condition: false}"), keys),
                         "http://cdn.example/y", None, 100)

    dev = enroll_device(client, owner["h"])
    got = client.get("/api/v1/agent/content", headers=dev["h"]).json()
    assert [(p["component"], p["version"], p["sha256"]) for p in got] == [("signatures", 3, row.sha256)]
    row.rollout_percent = 0
    db.commit()
    assert client.get("/api/v1/agent/content", headers=dev["h"]).json() == []


def test_rust_signed_fixture_verifies_in_python():
    """Cross-language check: the package produced by the Rust `cfscan sign` verifies here too."""
    root = Path(__file__).resolve().parents[2] / "agents/windows/tests/Cyberfort.Agent.Tests/fixtures"
    keys = {"test": (root / "test-key.pub").read_text().strip()}
    try:
        pkg = content.verify((root / "signatures.pkg").read_bytes(), keys)
    except content.PackageRejected as e:
        pytest.fail(str(e))
    assert pkg.manifest["component"] == "signatures"


def test_android_rules_content(db):
    store.apply_android(db, osv_android.parse_zip(android_zip()), None)
    db.commit()
    doc = json.loads(content.android_rules_content(db))
    e = next(x for x in doc["entries"] if x["cve"] == "CVE-2026-28597")
    assert e["patch_level"] == "2026-11-01" and {"14", "15", "16"} <= set(e["affected_versions"]) and e["vendor"] is None
    assert any(x["vendor"] == "qualcomm" for x in doc["entries"])


def _report(model_text: str, *, passed: bool = True, synthetic: bool = False, licensed: bool = True) -> dict:
    return {
        "model_id": f"pe-test-{uuid.uuid4().hex[:6]}", "feature_version": 1,
        "artifact_sha256": hashlib.sha256(model_text.encode()).hexdigest(),
        "dataset": {"name": "d", "license": "x", "commercial_use_approved": licensed, "synthetic": synthetic},
        "split": {"method": "time"}, "samples": {"used": 1}, "validation": {}, "test": {"auc": 0.999},
        "threshold": 0.9, "target_fpr": 0.001, "gates": {"passed": passed, "failures": [] if passed else ["x"]},
    }


def test_ml_model_requires_approval_before_publishing(db, client, owner):
    from app.models import AiModel, User
    from app.services import model_registry as reg

    priv = Ed25519PrivateKey.generate()
    keys = {"k1": priv.public_key().public_bytes_raw().hex()}
    owner_user = db.scalar(select(User).where(User.email == owner["email"]))
    text = '{"format":1,"model_id":"m"}' + uuid.uuid4().hex

    with pytest.raises(reg.ModelRegistryError, match="does not match"):
        reg.register(db, _report("other"), text)
    row = reg.register(db, _report(text), text)
    assert row.status == "validated"
    pkg = content.verify(_sign(priv, "k1", "ml_model", 1, text), keys)
    with pytest.raises(content.PackageRejected, match="not approved"):
        content.register(db, pkg, "https://cdn.example/m.pkg", "windows", 0)
    unknown = content.verify(_sign(priv, "k1", "ml_model", 1, "{}"), keys)
    with pytest.raises(content.PackageRejected, match="does not match any registered model"):
        content.register(db, unknown, "https://cdn.example/m.pkg", "windows", 0)

    viewer = User(organisation_id=owner_user.organisation_id, email=f"v-{uuid.uuid4().hex[:6]}@example.com",
                  password_hash="x", role="admin")
    db.add(viewer)
    db.flush()
    with pytest.raises(reg.ModelRegistryError, match="owner"):
        reg.approve(db, row.id, viewer)
    reg.approve(db, row.id, owner_user)
    published = content.register(db, pkg, "https://cdn.example/m.pkg", "windows", 0)
    db.commit()
    db.refresh(row)
    assert row.status == "released" and row.update_package_id == published.id and row.approved_by == owner_user.id

    for kwargs, msg in (({"synthetic": True}, "synthetic"), ({"licensed": False}, "licence"),
                        ({"passed": False}, "validated")):
        t = text + str(kwargs)
        r = reg.register(db, _report(t, **kwargs), t)
        assert r.status == ("candidate" if kwargs.get("passed") is False else "validated")
        with pytest.raises(reg.ModelRegistryError, match=msg):
            reg.approve(db, r.id, owner_user)
    db.rollback()
    assert db.get(AiModel, row.id).status == "released"


def test_github_asset_packages_are_served_through_the_backend(client, owner, db, monkeypatch):
    from app.api.routes import vulns

    priv = Ed25519PrivateKey.generate()
    keys = {"k1": priv.public_key().public_bytes_raw().hex()}
    asset = "https://api.github.com/repos/acme/cf/releases/assets/123"
    row = content.register(db, content.verify(_sign(priv, "k1", "yara", 7, "rule x {condition: false}"), keys),
                           asset, None, 100)
    db.commit()
    dev = enroll_device(client, owner["h"])
    got = client.get("/api/v1/agent/content", headers=dev["h"]).json()
    assert got[0]["artifact_url"].endswith(f"/api/v1/agent/content/{row.id}/artifact")

    seen = {}

    class R:
        status_code = 302
        headers = {"location": "https://objects.githubusercontent.com/x?sig=1"}

    def fake_get(url, headers, **kw):
        seen.update(url=url, accept=headers["Accept"])
        return R()

    monkeypatch.setattr(vulns.httpx, "get", fake_get)
    r = client.get(f"/api/v1/agent/content/{row.id}/artifact", headers=dev["h"], follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("https://objects.githubusercontent.com/")
    assert seen == {"url": asset, "accept": "application/octet-stream"}
    assert client.get(f"/api/v1/agent/content/{row.id}/artifact", follow_redirects=False).status_code == 401


def test_agent_vulnerability_scan_groups_findings_per_program(client, owner, db):
    load_nvd(db, "CVE-2024-38063", "CVE-2023-4863", "CVE-2021-44228")
    dev, d = _windows_device(db, client, owner, "Windows 10 Pro", "10.0.19045.4651", "22H2")
    empty = client.get("/api/v1/agent/vulnerabilities", headers=dev["h"]).json()
    assert empty["items"] == [] and empty["inventory_at"] is None

    inv = {"collected_at": datetime.now(UTC).isoformat(), "items": [
        {"name": "Mozilla Firefox (x64 en-US)", "vendor": "Mozilla", "version": "117.0"},
        {"name": "Google Chrome", "vendor": "Google LLC", "version": "116.0.5845.188"},
        {"name": "log4j", "vendor": "Apache", "version": "2.14.1"},
    ]}
    # Uploading the inventory runs the match straight away: no separate matching job is needed.
    assert client.put("/api/v1/agent/inventory", headers=dev["h"], json=inv).status_code == 200
    r = client.get("/api/v1/agent/vulnerabilities", headers=dev["h"])
    assert r.status_code == 200
    body = r.json()
    assert body["inventory_at"] is not None and body["assessed_at"] is not None
    by = {i["subject"]: i for i in body["items"]}
    assert set(by) == {"Windows 10 Pro", "Mozilla Firefox (x64 en-US)", "log4j"}   # Chrome is already fixed
    win = by["Windows 10 Pro"]
    assert win["is_os"] and win["status"] == "affected" and "CVE-2024-38063" in win["cve_ids"]
    assert win["fixed_version"] == "10.0.19045.4780" and "Windows Update" in win["advice"]
    ff = by["Mozilla Firefox (x64 en-US)"]
    assert ff["status"] == "affected" and ff["installed_version"] == "117.0" and "CVE-2023-4863" in ff["cve_ids"]
    assert ff["fixed_version"] and ff["advice"].startswith("Update Mozilla Firefox")
    assert by["log4j"]["status"] == "needs_review" and "not certain" in by["log4j"]["advice"]
    statuses = [i["status"] for i in body["items"]]
    assert statuses == sorted(statuses, key=lambda s: s != "affected")         # certain findings first

    # Another device sees none of this device's findings.
    other = enroll_device(client, owner["h"])
    assert client.get("/api/v1/agent/vulnerabilities", headers=other["h"]).json()["items"] == []
    # Updating Firefox clears it on the next inventory upload.
    inv["items"][0]["version"] = "118.0"
    client.put("/api/v1/agent/inventory", headers=dev["h"], json=inv)
    subjects = {i["subject"] for i in client.get("/api/v1/agent/vulnerabilities", headers=dev["h"]).json()["items"]}
    assert "Mozilla Firefox (x64 en-US)" not in subjects
