import copy
import json
from pathlib import Path

from sqlalchemy import select

from app.intel import matcher, store, sync
from app.intel.sources import msrc
from app.models import CveAffectedProduct, Device, ThreatIntelligenceSource
from tests.conftest import enroll_device

DOC = json.loads((Path(__file__).parent / "fixtures/intel/msrc-cvrf-constructed.json").read_text())


def test_parse_maps_windows_releases_and_skips_other_products():
    rows = msrc.parse_cvrf(DOC)
    got = {(r.product, r.arch): (r.fixed_build, r.kb) for r in rows}
    assert got == {
        ("windows_11_23h2", "x64"): ("10.0.22631.4037", "5041585"),
        ("windows_11_23h2", "arm64"): ("10.0.22631.4037", "5041585"),
        ("windows_10_22h2", "x64"): ("10.0.19045.4780", "5041580"),
        ("windows_server_2022", "x64"): ("10.0.20348.2700", "5042881"),
    }
    assert all(r.cve_id == "CVE-2024-38063" and r.severity == "Critical" and r.release == "2024-Aug" for r in rows)
    assert msrc.map_product("Windows 11 version 24H2 for ARM64-based Systems") == ("windows_11_24h2", "arm64")
    assert msrc.map_product("Windows Server 2012 R2 (Server Core installation)") == ("windows_server_2012_r2", "x64")
    assert msrc.map_product("Microsoft Edge (Chromium-based)") is None



def test_lowest_fixed_build_wins_when_a_later_kb_is_listed_first():
    doc = copy.deepcopy(DOC)
    v = next(x for x in doc["Vulnerability"] if x["CVE"] == "CVE-2024-38063")
    srv = next(r for r in v["Remediations"] if r.get("FixedBuild", "").startswith("10.0.20348"))
    later = {**copy.deepcopy(srv), "FixedBuild": "10.0.20348.2762", "Description": {"Value": "5044281"}}
    v["Remediations"].insert(0, later)
    rows = {(r.product, r.arch): (r.fixed_build, r.kb) for r in msrc.parse_cvrf(doc) if r.cve_id == "CVE-2024-38063"}
    assert rows[("windows_server_2022", "x64")] == ("10.0.20348.2700", "5042881")


def test_changed_releases():
    rel = [{"ID": "2024-Jul", "CurrentReleaseDate": "2024-07-09T07:00:00Z"},
           {"ID": "2024-Aug", "CurrentReleaseDate": "2024-08-20T07:00:00Z"},
           {"ID": "2024-Sep", "CurrentReleaseDate": "2024-09-10T07:00:00Z"},
           {"ID": "2024-Jun", "CurrentReleaseDate": "2024-09-01T07:00:00Z"}]  # revised later
    from datetime import UTC, datetime
    assert msrc.changed_releases(rel, None, initial=2) == ["2024-Jun", "2024-Sep"]
    assert msrc.changed_releases(rel, datetime(2024, 8, 25, tzinfo=UTC)) == ["2024-Jun", "2024-Sep"]


def _windows(client, owner, db, build: str, display: str, arch: str = "x64") -> Device:
    dev = db.get(Device, enroll_device(client, owner["h"])["device_id"])
    dev.os_name, dev.os_version, dev.os_build, dev.architecture = "Windows 11 Pro", build, display, arch
    db.commit()
    return dev


def test_device_build_is_compared_with_msrc_fixed_build(client, owner, db):
    store.apply_msrc(db, msrc.parse_cvrf(DOC), None)
    db.commit()
    old = _windows(client, owner, db, "10.0.22631.3880", "23H2")
    patched = _windows(client, owner, db, "10.0.22631.4037", "23H2")
    arm = _windows(client, owner, db, "10.0.22631.3880", "23H2", arch="ARM64")

    c = {x.cve_id: x for x in matcher.candidates_for(db, old)}["CVE-2024-38063"]
    assert c.status == "affected" and c.patch_known
    assert c.evidence["kb"] == "5041585" and c.evidence["fixed_build"] == "10.0.22631.4037"
    assert c.evidence["installed_version"] == "10.0.22631.3880"
    assert "CVE-2024-38063" not in {x.cve_id for x in matcher.candidates_for(db, patched)}
    assert {x.cve_id for x in matcher.candidates_for(db, arm)} == {"CVE-2024-38063"}

    # Re-applying replaces rather than duplicates.
    store.apply_msrc(db, msrc.parse_cvrf(DOC), None)
    db.commit()
    assert len(db.scalars(select(CveAffectedProduct).where(CveAffectedProduct.ecosystem == "MSRC",
                                                           CveAffectedProduct.cve_id == "CVE-2024-38063")).all()) == 4


def test_sync_msrc_with_fake_client(db):
    class Fake:
        def releases(self):
            return [{"ID": "2024-Aug", "CurrentReleaseDate": "2024-08-13T07:00:00Z"}]

        def document(self, rid):
            assert rid == "2024-Aug"
            return DOC

    from app.core.config import get_settings
    res = sync.sync_msrc(db, get_settings(), client=Fake())
    assert res["releases"] == 1 and res["rows"] == 4
    src = db.scalars(select(ThreatIntelligenceSource).where(ThreatIntelligenceSource.name == "MSRC CVRF")).one()
    assert src.last_success_at and src.sync_cursor["last_ids"] == ["2024-Aug"]
    assert sync.sync_msrc(db, get_settings(), client=Fake())["releases"] == 0  # nothing revised since
