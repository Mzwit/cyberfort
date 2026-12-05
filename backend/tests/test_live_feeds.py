"""Live checks against the real feeds. Skipped unless CYBERFORT_LIVE_FEEDS=1 (run by backend-ci's
`intel-live` job, because the development container cannot reach these hosts)."""
import os
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from app.intel.sources import epss, kev, msrc, nvd, osv_android

pytestmark = pytest.mark.skipif(os.environ.get("CYBERFORT_LIVE_FEEDS") != "1", reason="live feeds not enabled")


def test_nvd_live():
    c = nvd.NvdClient("https://services.nvd.nist.gov/rest/json/cves/2.0", os.environ.get("CYBERFORT_NVD_API_KEY"))
    end = datetime.now(UTC)
    items = []
    for raw in c.modified_between(end - timedelta(hours=6), end, page_size=50):
        items.append(nvd.parse_cve(raw))
        if len(items) >= 50:
            break
    assert items, "NVD returned no CVEs modified in the last 6 hours"
    assert all(nvd.CVE_ID.match(i.cve_id) for i in items)


def test_kev_live():
    doc, etag = kev.fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", None)
    version, entries = kev.parse(doc)
    assert len(entries) > 1000 and version


def test_epss_live():
    scores = epss.fetch("https://api.first.org/data/v1/epss", ["CVE-2021-44228", "CVE-2024-3094"])
    assert set(scores) == {"CVE-2021-44228", "CVE-2024-3094"}
    assert scores["CVE-2021-44228"][1] > 0.9


def test_osv_android_live():
    rows = osv_android.parse_zip(osv_android.fetch("https://osv-vulnerabilities.storage.googleapis.com/Android/all.zip"))
    assert len(rows) > 1000
    assert any(r.component == "kernel" for r in rows) and any(r.vendor == "qualcomm" for r in rows)


def test_hosts_reachable():
    assert httpx.get("https://api.osv.dev/v1/vulns/CVE-2024-3094", timeout=30).status_code == 200


def test_msrc_live():
    """The real August 2024 document must yield the fixed builds and KBs the offline fixture assumes."""
    c = msrc.MsrcClient("https://api.msrc.microsoft.com/cvrf/v3.0")
    assert any(r["ID"] == "2024-Aug" for r in c.releases())
    rows = [r for r in msrc.parse_cvrf(c.document("2024-Aug")) if r.cve_id == "CVE-2024-38063"]
    got = {(r.product, r.arch): (r.fixed_build, r.kb) for r in rows}
    assert got[("windows_11_23h2", "x64")] == ("10.0.22631.4037", "5041585"), got
    assert got[("windows_10_22h2", "x64")] == ("10.0.19045.4780", "5041580"), got
    doc = c.document("2024-Aug")
    names = {p["ProductID"]: p["Value"] for p in doc["ProductTree"]["FullProductName"]}
    vuln = next(v for v in doc["Vulnerability"] if v.get("CVE") == "CVE-2024-38063")
    listed = sorted({(r.get("FixedBuild"), msrc._val(r.get("Description")), names.get(pid))
                     for r in vuln.get("Remediations") or [] for pid in r.get("ProductID") or []
                     if names.get(pid, "").startswith("Windows Server 2022") and r.get("FixedBuild")})
    # Lowest listed fixed build wins (the document also lists a later cumulative update for this CVE).
    assert got[("windows_server_2022", "x64")] == ("10.0.20348.2655", "5041160"), listed
