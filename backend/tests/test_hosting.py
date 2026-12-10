"""Single-service hosting: portal served on the API origin, hosted-Postgres URLs, first-owner bootstrap."""
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings


def _portal(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text('<div id="root"></div>')
    (tmp_path / "assets" / "app-abc123.js").write_text("console.log(1)")
    (tmp_path / "secret.txt").write_text("outside?")
    return tmp_path


def test_portal_is_served_with_spa_fallback_and_csp(tmp_path, monkeypatch):
    from app.main import create_app

    monkeypatch.setattr(get_settings(), "portal_dir", str(_portal(tmp_path)))
    with TestClient(create_app()) as c:
        r = c.get("/")
        assert r.status_code == 200 and 'id="root"' in r.text
        assert "default-src 'self'" in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY"
        assert c.get("/devices/123").text == r.text  # client-side route
        a = c.get("/assets/app-abc123.js")
        assert a.status_code == 200 and "immutable" in a.headers["cache-control"]
        assert c.get("/assets/missing.js").status_code == 404
        assert c.get("/api/v1/nope").status_code == 404  # unknown API paths are not swallowed by the SPA
        assert c.get("/healthz").json() == {"status": "ok"}
        assert c.get("/api/v1/auth/me").status_code == 401  # API routes still win
        assert "outside" not in c.get("/../../etc/passwd").text


def test_hosted_postgres_urls_get_the_psycopg_driver():
    for url in ("postgres://u:p@h/db?sslmode=require", "postgresql://u:p@h/db?sslmode=require"):
        assert Settings(database_url=url).database_url == "postgresql+psycopg://u:p@h/db?sslmode=require"


def test_client_ip_uses_the_proxy_appended_address(client):
    from starlette.requests import Request

    from app.api.deps import client_ip

    s = get_settings()
    scope = {"type": "http", "headers": [(b"x-forwarded-for", b"6.6.6.6, 203.0.113.9")], "client": ("10.0.0.1", 1)}
    old = s.trust_forwarded_for
    s.trust_forwarded_for = True
    try:
        assert client_ip(Request(scope)) == "203.0.113.9"
    finally:
        s.trust_forwarded_for = old


def test_bootstrap_owner_only_when_empty(db, monkeypatch, capsys):
    from app import cli
    from app.models import User

    monkeypatch.setenv("BOOT_PW", "Correct-Horse-Battery-9")
    if db.query(User).count() == 0:
        assert cli.main(["create-owner", "--if-empty", "--org", "Boot", "--email", "boot@example.com",
                         "--password-env", "BOOT_PW"]) == 0
    assert cli.main(["create-owner", "--if-empty", "--org", "Again", "--email", "again@example.com",
                     "--password-env", "BOOT_PW"]) == 0
    assert "users already exist" in capsys.readouterr().out
    assert db.query(User).filter(User.email == "again@example.com").count() == 0


def test_production_needs_redis_unless_single_instance():
    import pytest
    secret = "x" * 40
    with pytest.raises(ValueError, match="REDIS_URL"):
        Settings(environment="production", jwt_secret=secret, redis_url=None)
    assert Settings(environment="production", jwt_secret=secret, redis_url=None, single_instance=True).single_instance


def test_ensure_consumer_org_creates_or_finds_the_slug(db, monkeypatch, capsys):
    import json

    from app import cli
    from app.models import Organisation

    monkeypatch.setattr(get_settings(), "consumer_org_slug", "consumer-test-slug")
    assert cli.main(["ensure-consumer-org"]) == 0
    first = json.loads(capsys.readouterr().out)
    # The test database holds several organisations, so a separate consumer organisation is created.
    assert first == {"ok": "created", "slug": "consumer-test-slug"}
    assert db.query(Organisation).filter(Organisation.slug == "consumer-test-slug").count() == 1
    assert cli.main(["ensure-consumer-org"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] == "exists"


def test_cli_main_guard_is_last_statement():
    """`python -m app.cli` runs main() at the guard; anything defined after it does not exist yet."""
    import ast
    import pathlib

    from app import cli

    tree = ast.parse(pathlib.Path(cli.__file__).read_text())
    last = tree.body[-1]
    assert isinstance(last, ast.If) and "__name__" in ast.unparse(last.test)
