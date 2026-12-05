from datetime import UTC, datetime, timedelta

from tests.conftest import enroll_device

NOW = lambda: datetime.now(UTC).isoformat()


def ev(i, severity="low", **kw):
    return {"client_event_id": f"evt-{i}", "event_type": "process.suspicious_parent", "severity": severity,
            "source": "behaviour_monitor", "summary": f"event {i}", "occurred_at": NOW(), **kw}


def test_event_ingest_is_idempotent(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/events", headers=dev["h"], json={"events": [ev(1), ev(2)]})
    assert r.json() == {"accepted": 2, "duplicates": 0}
    r = client.post("/api/v1/agent/events", headers=dev["h"], json={"events": [ev(2), ev(3)]})
    assert r.json() == {"accepted": 1, "duplicates": 1}
    items = client.get("/api/v1/events", headers=owner["h"]).json()["items"]
    assert len(items) == 3


def test_event_validation(client, owner):
    dev = enroll_device(client, owner["h"])
    future = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
    assert client.post("/api/v1/agent/events", headers=dev["h"],
                       json={"events": [ev(1, occurred_at=future)]}).status_code == 422
    assert client.post("/api/v1/agent/events", headers=dev["h"],
                       json={"events": [ev(1, severity="apocalyptic")]}).status_code == 422
    assert client.post("/api/v1/agent/events", headers=dev["h"],
                       json={"events": [ev("bad id with spaces")]}).status_code == 422
    naive = datetime.now().replace(tzinfo=None).isoformat()
    assert client.post("/api/v1/agent/events", headers=dev["h"],
                       json={"events": [ev(1, occurred_at=naive)]}).status_code == 422


def test_high_severity_event_creates_notification(client, owner):
    dev = enroll_device(client, owner["h"])
    client.post("/api/v1/agent/events", headers=dev["h"], json={"events": [ev(1, "critical"), ev(2, "low")]})
    notes = client.get("/api/v1/notifications", headers=owner["h"]).json()
    assert len(notes) == 1 and notes[0]["severity"] == "critical"
    r = client.post(f"/api/v1/notifications/{notes[0]['id']}/read", headers=owner["h"])
    assert r.json()["read_at"] is not None
    assert client.get("/api/v1/notifications?unread=true", headers=owner["h"]).json() == []


def test_event_pagination_and_filters(client, owner):
    dev = enroll_device(client, owner["h"])
    base = datetime.now(UTC) - timedelta(minutes=30)
    events = [ev(i, "high" if i % 5 == 0 else "low", occurred_at=(base + timedelta(seconds=i)).isoformat())
              for i in range(25)]
    client.post("/api/v1/agent/events", headers=dev["h"], json={"events": events})
    seen, cursor = [], None
    while True:
        url = "/api/v1/events?limit=10" + (f"&cursor={cursor}" if cursor else "")
        page = client.get(url, headers=owner["h"]).json()
        seen += [e["client_event_id"] for e in page["items"]]
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert len(seen) == 25 and len(set(seen)) == 25 and seen[0] == "evt-24"
    high = client.get("/api/v1/events?min_severity=high", headers=owner["h"]).json()["items"]
    assert {e["client_event_id"] for e in high} == {"evt-0", "evt-5", "evt-10", "evt-15", "evt-20"}


def test_network_events_store_no_urls(client, owner):
    dev = enroll_device(client, owner["h"])
    good = {"client_event_id": "n1", "occurred_at": NOW(), "direction": "outbound", "protocol": "tcp",
            "remote_host": "example.com", "remote_ip": "93.184.215.14", "remote_port": 443,
            "process_name": "chrome.exe", "verdict": "allowed", "risk": "info"}
    r = client.post("/api/v1/agent/network-events", headers=dev["h"], json={"events": [good]})
    assert r.json() == {"accepted": 1, "duplicates": 0}
    leaky = {**good, "client_event_id": "n2", "remote_host": "example.com/account?token=secret"}
    assert client.post("/api/v1/agent/network-events", headers=dev["h"], json={"events": [leaky]}).status_code == 422


def test_inventory_snapshot_replace(client, owner):
    dev = enroll_device(client, owner["h"])
    items = [
        {"name": "Mozilla Firefox (x64 en-US)", "vendor": "Mozilla", "version": "133.0", "install_source": "registry"},
        {"name": "7-Zip 24.08 (x64)", "vendor": "Igor Pavlov", "version": "24.08"},
    ]
    r = client.put("/api/v1/agent/inventory", headers=dev["h"], json={"collected_at": NOW(), "items": items})
    assert r.json() == {"total": 2, "added": 2, "updated": 0, "removed": 0}
    items[0]["version"] = "134.0"  # upgrade: old version row removed, new one added
    r = client.put("/api/v1/agent/inventory", headers=dev["h"], json={"collected_at": NOW(), "items": items[:1]})
    assert r.json() == {"total": 1, "added": 1, "updated": 0, "removed": 2}
    sw = client.get(f"/api/v1/devices/{dev['device_id']}/software", headers=owner["h"]).json()
    assert [(s["name"], s["version"]) for s in sw] == [("Mozilla Firefox (x64 en-US)", "134.0")]


def test_inventory_normalisation():
    from app.services.inventory import normalize_product, normalize_vendor
    assert normalize_vendor("Microsoft Corporation") == "microsoft"
    assert normalize_vendor("Oracle America, Inc.") == "oracle america"
    assert normalize_product("Mozilla Firefox (x64 en-US)") == "mozilla firefox"
    assert normalize_product("7-Zip 24.08 (x64)") == "7-zip"


EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def scan(client_scan_id="scan-1", results=None, **kw):
    start = datetime.now(UTC) - timedelta(minutes=2)
    return {"client_scan_id": client_scan_id, "scan_type": "quick", "status": "completed",
            "started_at": start.isoformat(), "finished_at": (start + timedelta(minutes=1)).isoformat(),
            "objects_scanned": 1234, "engine_version": "0.1.0", "signature_version": "1",
            "results": results or [], **kw}


def test_scan_report_with_agent_detection(client, owner):
    dev = enroll_device(client, owner["h"])
    result = {"object_path": r"C:\Users\test\Downloads\eicar.com", "sha256": EICAR_SHA256.upper(),
              "verdict": "malicious", "detection_method": "signature", "threat_name": "EICAR-Test-File",
              "confidence": 1.0,
              "threat": {"threat_name": "EICAR-Test-File", "category": "test", "severity": "high",
                         "detection_method": "signature", "confidence": 1.0, "action_taken": "quarantined",
                         "explanation": "SHA-256 matches the EICAR anti-malware test file"}}
    r = client.post("/api/v1/agent/scans", headers=dev["h"], json=scan(results=[result]))
    assert r.status_code == 201, r.text
    assert r.json()["threats_found"] == 1 and r.json()["objects_scanned"] == 1234
    retry = client.post("/api/v1/agent/scans", headers=dev["h"], json=scan(results=[result]))
    assert retry.json()["id"] == r.json()["id"]  # idempotent
    threats = client.get("/api/v1/threats", headers=owner["h"]).json()
    assert len(threats) == 1
    t = threats[0]
    assert t["status"] == "quarantined" and t["sha256"] == EICAR_SHA256  # normalised to lowercase
    notes = client.get("/api/v1/notifications", headers=owner["h"]).json()
    assert "EICAR-Test-File" in notes[0]["title"]
    analyst = owner["h"]
    r = client.patch(f"/api/v1/threats/{t['id']}", headers=analyst, json={"status": "allowed", "note": "test file"})
    assert r.json()["status"] == "allowed" and r.json()["resolved_at"]


def test_clean_scan_stores_no_fake_findings(client, owner):
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/scans", headers=dev["h"], json=scan())
    assert r.json()["threats_found"] == 0
    assert client.get("/api/v1/threats", headers=owner["h"]).json() == []
    assert client.get("/api/v1/notifications", headers=owner["h"]).json() == []


def test_scan_validation(client, owner):
    dev = enroll_device(client, owner["h"])
    start = datetime.now(UTC) - timedelta(minutes=1)
    bad = scan(started_at=start.isoformat(), finished_at=(start - timedelta(minutes=5)).isoformat())
    assert client.post("/api/v1/agent/scans", headers=dev["h"], json=bad).status_code == 422
    bad_hash = scan(results=[{"object_path": "x", "sha256": "not-a-hash", "verdict": "malicious"}])
    assert client.post("/api/v1/agent/scans", headers=dev["h"], json=bad_hash).status_code == 422
    clean_row = scan(results=[{"object_path": "x", "verdict": "clean"}])
    assert client.post("/api/v1/agent/scans", headers=dev["h"], json=clean_row).status_code == 422
    conf = scan(results=[{"object_path": "x", "verdict": "malicious", "confidence": 1.5}])
    assert client.post("/api/v1/agent/scans", headers=dev["h"], json=conf).status_code == 422
