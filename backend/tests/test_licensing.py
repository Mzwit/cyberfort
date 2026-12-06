"""Consumer edition: free trial self-enrolment, licence keys, Paddle webhooks, public site and download."""
import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.core.config import get_settings
from app.models import Device, Licence, Organisation
from app.services import licensing, paddle
from tests.conftest import bearer

FP = hashlib.sha256(b"machine-1").hexdigest()
SECRET = "pdl_ntfset_test_secret"


@pytest.fixture
def consumer(db, monkeypatch):
    org = Organisation(name="CYBERFORT Consumers", slug=f"consumers-{uuid.uuid4().hex[:6]}")
    db.add(org)
    db.commit()
    s = get_settings()
    monkeypatch.setattr(s, "consumer_org_slug", org.slug)
    monkeypatch.setattr(s, "paddle_webhook_secret", SECRET)
    monkeypatch.setattr(s, "paddle_price_id", "pri_personal")
    return org


def consumer_enroll(client, fp=FP, hostname="HOME-PC"):
    body = {"platform": "windows", "hostname": hostname, "os_name": "Windows 11 Home", "os_version": "10.0.26100",
            "agent_version": "0.2.0", "hardware_fingerprint": fp}
    r = client.post("/api/v1/agent/enroll-consumer", json=body)
    assert r.status_code == 201, r.text
    e = r.json()
    t = client.post("/api/v1/agent/token", json={"device_id": e["device_id"], "device_secret": e["device_secret"]})
    return {**e, "h": bearer(t.json()["access_token"])}


def heartbeat(client, dev):
    r = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "0.2.0"})
    assert r.status_code == 200, r.text
    return r.json()["entitlement"]


def sign(body: bytes, ts: int | None = None) -> str:
    ts = ts or int(time.time())
    return f"ts={ts};h1=" + hmac.new(SECRET.encode(), f"{ts}:".encode() + body, hashlib.sha256).hexdigest()


def webhook(client, event: dict):
    body = json.dumps(event).encode()
    return client.post("/api/v1/billing/paddle/webhook", content=body,
                       headers={"Paddle-Signature": sign(body), "Content-Type": "application/json"})


def txn_event(txn="txn_01", sub=None, email="buyer@example.com", qty=1, period_end=None, eid=None):
    data = {"id": txn, "status": "completed", "customer_id": "ctm_01", "subscription_id": sub,
            "custom_data": {"email": email} if email else None,
            "items": [{"price": {"id": "pri_personal"}, "quantity": qty}],
            "billing_period": {"starts_at": "2026-12-06T00:00:00Z", "ends_at": period_end} if period_end else None}
    return {"event_id": eid or f"evt_{uuid.uuid4().hex}", "event_type": "transaction.completed", "data": data}


def test_key_format_and_normalisation():
    key = licensing.generate_key()
    assert key.startswith("CF-") and len(key.split("-")) == 6
    assert licensing.key_hash(key) == licensing.key_hash(key.lower().replace("-", " "))
    # look-alike letters typed by a human map to the digits
    assert licensing.normalise_key(key.replace("0", "O").replace("1", "I")) == licensing.normalise_key(key)
    with pytest.raises(licensing.LicenceError):
        licensing.key_hash("not a key")


def test_self_enrolment_disabled_without_consumer_org(client):
    r = client.post("/api/v1/agent/enroll-consumer", json={
        "platform": "windows", "hostname": "x", "os_name": "Windows", "os_version": "10", "agent_version": "1",
        "hardware_fingerprint": FP})
    assert r.status_code == 404


def test_trial_then_expiry_then_licence(client, db, consumer):
    dev = consumer_enroll(client)
    ent = heartbeat(client, dev)
    assert ent["state"] == "trial" and ent["protected"] is True
    ends = datetime.fromisoformat(ent["trial_ends_at"])
    assert timedelta(days=13) < ends - datetime.now(UTC) <= timedelta(days=14)

    d = db.get(Device, uuid.UUID(dev["device_id"]))
    d.trial_ends_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    ent = heartbeat(client, dev)
    assert ent["state"] == "expired" and ent["protected"] is False
    assert client.get("/api/v1/agent/content", headers=dev["h"]).json() == []

    lic, key = licensing.create_licence(db, organisation_id=consumer.id, expires_at=None, customer_email=None)
    db.commit()
    r = client.post("/api/v1/agent/licence", headers=dev["h"], json={"licence_key": "nope-nope-nope"})
    assert r.status_code == 422
    r = client.post("/api/v1/agent/licence", headers=dev["h"], json={"licence_key": key.lower()})
    assert r.status_code == 200 and r.json()["state"] == "licensed"
    assert r.json()["licence_hint"] == key[-4:]
    assert heartbeat(client, dev)["state"] == "licensed"


def test_reinstall_keeps_trial_end_and_licence(client, db, consumer):
    first = consumer_enroll(client)
    lic, key = licensing.create_licence(db, organisation_id=consumer.id, expires_at=None, customer_email=None)
    db.commit()
    assert client.post("/api/v1/agent/licence", headers=first["h"], json={"licence_key": key}).status_code == 200
    d1 = db.get(Device, uuid.UUID(first["device_id"]))
    d1.trial_ends_at = datetime.now(UTC) - timedelta(days=30)
    db.commit()
    second = consumer_enroll(client)  # same hardware fingerprint
    ent = heartbeat(client, second)
    assert ent["state"] == "licensed"
    db.expire_all()
    assert db.get(Device, uuid.UUID(first["device_id"])).licence_id is None
    d2 = db.get(Device, uuid.UUID(second["device_id"]))
    assert d2.trial_ends_at == d1.trial_ends_at  # no fresh trial


def test_seats_are_enforced_and_stale_seats_released(client, db, consumer):
    lic, key = licensing.create_licence(db, organisation_id=consumer.id, expires_at=None, customer_email=None)
    db.commit()
    a = consumer_enroll(client, fp=hashlib.sha256(b"a").hexdigest(), hostname="A")
    b = consumer_enroll(client, fp=hashlib.sha256(b"b").hexdigest(), hostname="B")
    assert client.post("/api/v1/agent/licence", headers=a["h"], json={"licence_key": key}).status_code == 200
    r = client.post("/api/v1/agent/licence", headers=b["h"], json={"licence_key": key})
    assert r.status_code == 409 and "seat" in r.json()["detail"]
    da = db.get(Device, uuid.UUID(a["device_id"]))
    da.last_seen_at = datetime.now(UTC) - timedelta(days=30)
    db.commit()
    assert client.post("/api/v1/agent/licence", headers=b["h"], json={"licence_key": key}).status_code == 200


def test_expired_and_revoked_licences_are_refused(client, db, consumer):
    dev = consumer_enroll(client)
    _, k1 = licensing.create_licence(db, organisation_id=consumer.id, expires_at=datetime.now(UTC) - timedelta(days=1),
                                     customer_email=None)
    lic2, k2 = licensing.create_licence(db, organisation_id=consumer.id, expires_at=None, customer_email=None)
    lic2.status = "revoked"
    db.commit()
    assert "expired" in client.post("/api/v1/agent/licence", headers=dev["h"], json={"licence_key": k1}).json()["detail"]
    assert "revoked" in client.post("/api/v1/agent/licence", headers=dev["h"], json={"licence_key": k2}).json()["detail"]


def test_managed_devices_are_not_licensed(client, owner):
    from tests.conftest import enroll_device
    dev = enroll_device(client, owner["h"])
    r = client.post("/api/v1/agent/heartbeat", headers=dev["h"], json={"agent_version": "0.1.0"})
    assert r.json()["entitlement"]["state"] == "managed" and r.json()["entitlement"]["protected"] is True


def test_paddle_signature_verification():
    body = b'{"a":1}'
    paddle.verify_signature(sign(body), body, SECRET)
    for bad in (None, "garbage", sign(b"other"), sign(body, ts=int(time.time()) - 3600)):
        with pytest.raises(paddle.SignatureError):
            paddle.verify_signature(bad, body, SECRET)


def test_webhook_rejects_bad_signature(client, consumer):
    r = client.post("/api/v1/billing/paddle/webhook", content=b"{}", headers={"Paddle-Signature": "ts=1;h1=00"})
    assert r.status_code == 401


def test_one_time_purchase_creates_licence_and_emails_key(client, db, consumer, monkeypatch):
    sent = []
    from app.services import mailer
    monkeypatch.setattr(mailer, "configured", lambda: True)
    monkeypatch.setattr(mailer, "send", lambda to, subject, text: sent.append((to, subject, text)) or True)
    ev = txn_event(qty=2)
    r = webhook(client, ev)
    assert r.status_code == 200 and r.json()["status"] == "created"
    assert webhook(client, ev).json()["status"] == "duplicate"  # same event id redelivered
    lic = db.query(Licence).one()
    assert lic.seats == 2 and lic.provider_ref == "txn_01" and lic.customer_email == "buyer@example.com"
    assert lic.expires_at > datetime.now(UTC) + timedelta(days=360)
    assert len(sent) == 1 and sent[0][0] == "buyer@example.com"
    key = next(w for w in sent[0][2].split() if w.startswith("CF-"))
    db.refresh(lic)
    assert lic.emailed_at is not None
    dev = consumer_enroll(client)
    assert client.post("/api/v1/agent/licence", headers=dev["h"], json={"licence_key": key}).json()["state"] == "licensed"


def test_subscription_renewal_cancel_and_refund(client, db, consumer, monkeypatch):
    from app.services import mailer
    monkeypatch.setattr(mailer, "send", lambda *a: True)
    end1 = (datetime.now(UTC) + timedelta(days=365)).isoformat().replace("+00:00", "Z")
    assert webhook(client, txn_event(txn="txn_a", sub="sub_1", period_end=end1)).json()["status"] == "created"
    end2 = (datetime.now(UTC) + timedelta(days=730)).isoformat().replace("+00:00", "Z")
    assert webhook(client, txn_event(txn="txn_b", sub="sub_1", period_end=end2)).json()["status"] == "renewed"
    lic = db.query(Licence).one()
    assert lic.expires_at > datetime.now(UTC) + timedelta(days=729)
    r = webhook(client, {"event_id": "evt_c", "event_type": "subscription.canceled",
                         "data": {"id": "sub_1", "status": "canceled"}})
    assert r.json()["status"] == "canceled"
    db.refresh(lic)
    assert lic.expires_at <= datetime.now(UTC)
    r = webhook(client, {"event_id": "evt_r", "event_type": "adjustment.created",
                         "data": {"action": "refund", "status": "approved", "type": "full",
                                  "subscription_id": "sub_1", "transaction_id": "txn_b"}})
    assert r.json()["status"] == "refunded"
    db.refresh(lic)
    assert lic.status == "revoked"


def test_admin_licence_management(client, owner, db):
    from tests.conftest import make_user
    r = client.post("/api/v1/licences", headers=owner["h"], json={"customer_email": "c@example.com", "seats": 3})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["licence_key"].startswith("CF-") and body["licence"]["seats"] == 3
    lid = body["licence"]["id"]
    assert [x["id"] for x in client.get("/api/v1/licences", headers=owner["h"]).json()] == [lid]
    new = client.post(f"/api/v1/licences/{lid}/reissue", headers=owner["h"]).json()
    assert new["licence_key"] != body["licence_key"]
    assert client.post(f"/api/v1/licences/{lid}/revoke", headers=owner["h"]).json()["status"] == "revoked"
    analyst = make_user(client, owner["h"], "analyst")
    assert client.get("/api/v1/licences", headers=analyst).status_code == 403
    other = client.post("/api/v1/auth/register", json={"organisation_name": "Other", "email": "o@example.com",
                                                       "password": "correct horse battery staple"}).json()
    assert client.post(f"/api/v1/licences/{lid}/revoke", headers=bearer(other["access_token"])).status_code == 404


def test_public_site_and_download(client, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api.routes import public
    from app.main import create_app

    s = get_settings()
    monkeypatch.setattr(s, "site_enabled", True)
    monkeypatch.setattr(s, "support_email", "help@example.com")
    monkeypatch.setattr(s, "seller_name", "Example <Trading>")
    monkeypatch.setattr(s, "paddle_client_token", "test_tok")
    monkeypatch.setattr(s, "paddle_price_id", "pri_1")
    monkeypatch.setattr(s, "download_repo", "acme/cf")
    monkeypatch.setattr(public, "latest_installer", lambda: {"id": 7, "name": "CyberfortSetup-1.0.0.exe"})

    class R:
        status_code = 302
        headers = {"location": "https://objects.githubusercontent.com/signed"}

    monkeypatch.setattr(public.httpx, "get", lambda *a, **k: R())
    with TestClient(create_app()) as c:
        home = c.get("/")
        assert home.status_code == 200 and "Download free trial" in home.text and "14 days" in home.text
        assert "https://cdn.paddle.com" in home.headers["content-security-policy"]
        terms = c.get("/terms").text
        assert "Example &lt;Trading&gt;" in terms and "help@example.com" in terms
        assert c.get("/site/site.js").status_code == 200 and c.get("/site/../main.py").status_code == 404
        cfg = c.get("/api/v1/public/site-config").json()
        assert cfg["checkout"]["price_id"] == "pri_1" and cfg["download_available"] is True
        r = c.get("/download/windows", follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "https://objects.githubusercontent.com/signed"


def test_portal_under_console_prefix(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import create_app

    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text('<div id="root"></div>')
    (tmp_path / "assets" / "a.js").write_text("1")
    s = get_settings()
    monkeypatch.setattr(s, "site_enabled", True)
    monkeypatch.setattr(s, "portal_dir", str(tmp_path))
    monkeypatch.setattr(s, "portal_base", "/console/")
    with TestClient(create_app()) as c:
        assert "Download" in c.get("/").text  # website owns /
        assert c.get("/console/devices").text == '<div id="root"></div>'
        assert c.get("/console/assets/a.js").status_code == 200
        assert c.get("/console", follow_redirects=False).headers["location"] == "/console/"


def test_installer_comes_from_newest_release_that_has_it(monkeypatch):
    from app.api.routes import public

    s = get_settings()
    monkeypatch.setattr(s, "download_repo", "acme/cf-pick")
    public._cache.clear()
    releases = [
        {"tag_name": "v1.2.0", "draft": True, "assets": [{"id": 1, "name": "CyberfortSetup-1.2.0.exe"}]},
        {"tag_name": "v1.1.0", "draft": False, "assets": []},  # just published, CI still attaching files
        {"tag_name": "v1.0.0", "draft": False, "assets": [{"id": 3, "name": "notes.txt"},
                                                          {"id": 4, "name": "CyberfortSetup-1.0.0.exe", "size": 9}]},
    ]

    class R:
        status_code = 200

        def json(self):
            return releases

    monkeypatch.setattr(public.httpx, "get", lambda *a, **k: R())
    try:
        assert public.latest_installer() == {"id": 4, "name": "CyberfortSetup-1.0.0.exe", "version": "v1.0.0", "size": 9}
    finally:
        public._cache.clear()
