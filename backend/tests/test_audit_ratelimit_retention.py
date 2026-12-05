import shutil
import socket
import subprocess
import time
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text

from app.core import ratelimit
from app.core.config import get_settings
from app.models import AuditLog, SecurityEvent
from app.services import retention
from tests.conftest import PASSWORD, enroll_device


def test_audit_chain_valid_then_detects_tampering(client, owner, db):
    enroll_device(client, owner["h"])
    client.post("/api/v1/auth/login", json={"email": owner["email"], "password": "nope nope nope"})
    r = client.get("/api/v1/audit-logs/verify", headers=owner["h"]).json()
    assert r["valid"] and r["checked"] >= 4
    actions = {a["action"] for a in client.get("/api/v1/audit-logs", headers=owner["h"]).json()}
    assert {"auth.register", "enrollment_token.create", "device.enroll", "auth.login"} <= actions
    # an attacker with DB access edits an entry
    target = db.execute(select(AuditLog).where(AuditLog.action == "device.enroll")).scalar_one()
    db.execute(text("UPDATE audit_logs SET details = '{\"hostname\": \"innocent\"}' WHERE id = :i"), {"i": target.id})
    db.commit()
    r = client.get("/api/v1/audit-logs/verify", headers=owner["h"]).json()
    assert r == {"valid": False, "checked": r["checked"], "first_bad_id": target.id, "reason": "hash mismatch"}


def test_audit_detects_deleted_entry(client, owner, db):
    enroll_device(client, owner["h"])
    middle = db.execute(select(AuditLog.id).order_by(AuditLog.id).offset(1).limit(1)).scalar()
    db.execute(text("DELETE FROM audit_logs WHERE id = :i"), {"i": middle})
    db.commit()
    r = client.get("/api/v1/audit-logs/verify", headers=owner["h"]).json()
    assert not r["valid"] and r["reason"] == "broken link"


def test_request_id_propagates_to_audit(client):
    r = client.post("/api/v1/auth/register", headers={"X-Request-ID": "trace-abc-123"},
                    json={"organisation_name": "Trace Org", "email": "trace@example.com", "password": PASSWORD})
    assert r.headers["X-Request-ID"] == "trace-abc-123"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    logs = client.get("/api/v1/audit-logs", headers=h).json()
    assert logs[0]["request_id"] == "trace-abc-123"
    bad = client.get("/healthz", headers={"X-Request-ID": "evil\nheader"})
    assert bad.headers["X-Request-ID"] != "evil\nheader"


def test_login_rate_limit(client):
    statuses = [client.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "y" * 12}).status_code
                for _ in range(12)]
    assert statuses[:10] == [401] * 10 and statuses[10:] == [429, 429]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.mark.skipif(shutil.which("redis-server") is None, reason="redis-server not installed")
def test_redis_rate_limit_backend():
    port = _free_port()
    proc = subprocess.Popen(["redis-server", "--port", str(port), "--save", "", "--appendonly", "no"],
                            stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.1)
        ratelimit.set_backend(ratelimit.RedisBackend(f"redis://127.0.0.1:{port}/0"))
        results = [ratelimit.check("t", "1.2.3.4", "3/60")[0] for _ in range(5)]
        assert results == [True, True, True, False, False]
        assert ratelimit.check("t", "5.6.7.8", "3/60")[0]  # separate identity
    finally:
        ratelimit.set_backend(ratelimit.MemoryBackend())
        proc.terminate()
        proc.wait()


def test_retention_purges_only_expired_rows(client, owner, db):
    dev = enroll_device(client, owner["h"])
    now = datetime.now(UTC)
    old = (now - timedelta(days=200)).isoformat()
    events = [{"client_event_id": "old", "event_type": "x.y", "severity": "low", "source": "t", "summary": "old",
               "occurred_at": old},
              {"client_event_id": "new", "event_type": "x.y", "severity": "low", "source": "t", "summary": "new",
               "occurred_at": now.isoformat()}]
    client.post("/api/v1/agent/events", headers=dev["h"], json={"events": events})
    counts = retention.purge(db, get_settings())
    assert counts["security_events"] == 1
    remaining = db.execute(select(SecurityEvent.client_event_id)).scalars().all()
    assert remaining == ["new"]
    assert client.get("/api/v1/audit-logs/verify", headers=owner["h"]).json()["valid"]


def test_production_config_refuses_insecure_secret(monkeypatch):
    from pydantic import ValidationError

    from app.core.config import Settings
    with pytest.raises(ValidationError):
        Settings(environment="production", redis_url="redis://x")
    with pytest.raises(ValidationError):
        Settings(environment="production", jwt_secret="x" * 40)  # missing redis
    Settings(environment="production", jwt_secret="x" * 40, redis_url="redis://x")


def test_health_endpoints(client):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json()["database"] == "up"
