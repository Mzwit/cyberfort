from app.core.config import get_settings


def test_oversized_bodies_are_rejected_before_parsing(client):
    limit = get_settings().max_request_bytes
    big = b'{"email":"' + b"a" * (limit + 10) + b'"}'
    r = client.post("/api/v1/auth/login", content=big, headers={"Content-Type": "application/json"})
    assert r.status_code == 413

    def chunks():  # no Content-Length: counted while streaming
        for _ in range(limit // 65536 + 2):
            yield b" " * 65536

    r = client.post("/api/v1/auth/login", content=chunks(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    ok = client.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": "x"})
    assert ok.status_code == 401


def test_security_headers(client):
    r = client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_production_hides_schema(monkeypatch):
    from app import main

    monkeypatch.setenv("CYBERFORT_ENVIRONMENT", "production")
    monkeypatch.setenv("CYBERFORT_JWT_SECRET", "x" * 40)
    monkeypatch.setenv("CYBERFORT_REDIS_URL", "redis://localhost:6379/0")
    get_settings.cache_clear()
    try:
        app = main.create_app()
        assert app.openapi_url is None and app.docs_url is None
    finally:
        get_settings.cache_clear()


def test_self_registration_is_off_in_production_unless_enabled(client, monkeypatch):
    from app.core.config import get_settings

    body = {"organisation_name": "Mallory Inc", "email": "m@example.com", "password": "Correct-Horse-Battery-9"}
    s = get_settings()
    monkeypatch.setattr(s, "environment", "production")
    r = client.post("/api/v1/auth/register", json=body)
    assert r.status_code == 403
    monkeypatch.setattr(s, "allow_self_registration", True)
    assert client.post("/api/v1/auth/register", json=body).status_code == 201
