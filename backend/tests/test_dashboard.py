from tests.conftest import enroll_device, make_user
from tests.test_ingest import EICAR_SHA256, scan


def test_dashboard_counts_only_reported_facts(client, owner, db):
    empty = client.get("/api/v1/dashboard/summary", headers=owner["h"])
    assert empty.status_code == 200, empty.text
    e = empty.json()
    assert e["devices"]["total"] == 0 and e["threats"]["active_total"] == 0 and e["top_vulnerabilities"] == []
    assert "score" not in str(e).lower().replace("risk_score", "")

    reporting = enroll_device(client, owner["h"])
    silent = enroll_device(client, owner["h"], platform="android")
    from datetime import UTC, datetime, timedelta

    from app.models import Device
    d = db.get(Device, silent["device_id"])
    d.last_seen_at = datetime.now(UTC) - timedelta(days=2)
    d.security_state = {"realtime_protection": True}  # old report: must not count as protected now
    db.commit()
    assert client.post("/api/v1/agent/heartbeat", headers=reporting["h"], json={
        "agent_version": "0.1.1", "protection": {"realtime_protection": False, "device_integrity": "ok"}}).status_code == 200
    result = {"object_path": r"C:\x\eicar.com", "sha256": EICAR_SHA256, "verdict": "malicious",
              "detection_method": "signature", "threat_name": "EICAR-Test-File", "confidence": 1.0,
              "threat": {"threat_name": "EICAR-Test-File", "severity": "high", "detection_method": "signature",
                         "confidence": 1.0, "action_taken": "none"}}
    assert client.post("/api/v1/agent/scans", headers=reporting["h"], json=scan(results=[result])).status_code == 201

    s = client.get("/api/v1/dashboard/summary", headers=owner["h"]).json()
    assert s["devices"]["active"] == 2 and s["devices"]["by_platform"] == {"windows": 1, "android": 1}
    assert s["devices"]["seen_last_24h"] == 1 and s["devices"]["stale"] == 1, "device silent for 2 days is stale"
    p = s["protection"]
    assert p["reporting"] == 1 and p["no_recent_report"] == 1 and p["realtime_off"] == 1 and p["realtime_on"] == 0
    assert s["threats"]["active_by_severity"] == {"high": 1} and s["threats"]["detected_last_7d"] == 1
    assert s["scans"]["last_7d_by_status"] == {"completed": 1}

    viewer = make_user(client, owner["h"], "viewer")
    assert client.get("/api/v1/dashboard/summary", headers=viewer).status_code == 200
    assert client.get("/api/v1/ai-models", headers=viewer).status_code == 403
    assert client.get("/api/v1/content-packages", headers=owner["h"]).status_code == 200
    assert isinstance(client.get("/api/v1/ai-models", headers=owner["h"]).json(), list)


def test_dashboard_is_scoped_to_organisation(client, owner):
    from tests.conftest import register
    enroll_device(client, owner["h"])
    _, other = register(client)
    s = client.get("/api/v1/dashboard/summary", headers={"Authorization": f"Bearer {other['access_token']}"}).json()
    assert s["devices"]["total"] == 0


def test_dashboard_vulnerability_aggregates(client, owner, db):
    import uuid
    from datetime import UTC, datetime

    from app.models import CveRecord, VulnerabilityAssessment

    dev = enroll_device(client, owner["h"])
    now = datetime.now(UTC)
    a, b = f"CVE-2099-{uuid.uuid4().int % 90000 + 10000}", f"CVE-2099-{uuid.uuid4().int % 90000 + 10000}"
    db.add_all([
        CveRecord(cve_id=a, description="x", published_at=now, last_modified_at=now, severity="CRITICAL",
                  cvss_score=9.8, in_cisa_kev=True, content_hash="a" * 64),
        CveRecord(cve_id=b, description="y", published_at=now, last_modified_at=now, severity=None, content_hash="b" * 64),
    ])
    db.flush()
    db.add_all([
        VulnerabilityAssessment(device_id=dev["device_id"], cve_id=a, status="affected", match_evidence={},
                                risk_score=91.0, matcher_version="t"),
        VulnerabilityAssessment(device_id=dev["device_id"], cve_id=b, status="needs_review", match_evidence={},
                                matcher_version="t"),
    ])
    db.commit()
    v = client.get("/api/v1/dashboard/summary", headers=owner["h"]).json()
    assert v["vulnerabilities"] == {"affected_by_severity": {"critical": 1}, "affected_total": 1, "needs_review": 1,
                                    "kev_open": 1, "devices_affected": 1}
    top = v["top_vulnerabilities"]
    assert [t["cve_id"] for t in top] == [a, b] and top[0]["in_cisa_kev"] and top[0]["severity"] == "critical"
