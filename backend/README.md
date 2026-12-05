# CYBERFORT backend

FastAPI + PostgreSQL service for user/organisation management, device enrolment, security telemetry ingestion and a tamper-evident audit trail. Phase 2 of the roadmap.

## Run locally

```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export CYBERFORT_DATABASE_URL=postgresql+psycopg://cyberfort:devpass@localhost:5432/cyberfort
alembic upgrade head
uvicorn app.main:app --reload
```

Bootstrap an owner without the public sign-up endpoint: `python -m app.cli create-owner --org "Acme" --email you@example.com`.

## Tests

The suite runs against a **real PostgreSQL** database (it drops and re-migrates the schema in the test database) and starts a throwaway `redis-server` if one is installed.

```bash
createdb cyberfort_test   # owned by the user in the URL below
export CYBERFORT_TEST_DATABASE_URL=postgresql+psycopg://cyberfort:devpass@localhost:5432/cyberfort_test
pytest          # 49 tests
ruff check app tests
```

Covered: migrations (all spec tables, up/down round trip, model/migration drift, CHECK constraints), registration/login/lockout, refresh-token rotation and reuse detection, token invalidation on password/role change, `alg=none` and tampered tokens, RBAC and tenant isolation, enrolment token expiry/revocation/single use, device credential rotation and revocation, idempotent event/scan ingestion, input validation (future timestamps, bad hashes, URLs in network events), inventory snapshot replacement, keyset pagination, audit hash chain (detects edits and deletions), rate limiting (memory and Redis), retention, production config guards, health checks.

## Configuration

Environment variables, prefix `CYBERFORT_` (see `app/core/config.py`). Production (`CYBERFORT_ENVIRONMENT=production`) refuses to start without a ≥32-char `JWT_SECRET` and a `REDIS_URL`, and disables `/docs`.

| Variable | Default |
|---|---|
| `DATABASE_URL` | local dev Postgres |
| `REDIS_URL` | unset → in-memory rate limits (dev only) |
| `JWT_SECRET`, `JWT_KEY_ID`, `JWT_PREVIOUS_SECRETS` | dev secret, `k1`, `{}` (JSON map kid→secret for rotation) |
| `USER_ACCESS_TOKEN_MINUTES` / `REFRESH_TOKEN_DAYS` / `DEVICE_ACCESS_TOKEN_MINUTES` | 15 / 14 / 30 |
| `RATE_LIMIT_LOGIN` / `_ENROLL` / `_DEVICE_TOKEN` | `10/60`, `20/60`, `30/60` per IP |
| `RETENTION_*_DAYS` | events 180, network 30, audit 365, notifications 90 |
| `TRUST_FORWARDED_FOR` | false (set true only behind your own proxy) |

## Operations

* `python -m app.cli retention` — run daily (cron/systemd timer; Celery beat in Phase 5).
* `python -m app.cli verify-audit` — exit code 2 if the audit chain is broken.
* Logs are JSON lines on stdout with `request_id` (also returned as `X-Request-ID`).

## API

Base path `/api/v1`. Full schema: [`../docs/api/openapi.json`](../docs/api/openapi.json).

**Users** (Bearer = user access token)

| Method | Path | Permission |
|---|---|---|
| POST | `/auth/register` | public, rate limited — creates org + owner |
| POST | `/auth/login`, `/auth/refresh` | public, rate limited |
| POST | `/auth/logout`, `/auth/change-password`; GET `/auth/me` | any user |
| GET/POST | `/users`; PATCH `/users/{id}` | users:read / users:manage |
| GET/POST/DELETE | `/enrollment-tokens[/{id}]` | devices:enroll (admin+) |
| GET | `/devices`, `/devices/{id}`, `/devices/{id}/software`, `/devices/{id}/scans` | devices:read |
| PATCH | `/devices/{id}`; POST `/devices/{id}/revoke`; DELETE `/devices/{id}?confirm=true` | devices:manage |
| GET/POST | `/groups`, `/policies` (policies are versioned, immutable) | devices:read / policies:manage |
| GET | `/threats`, `/events` (keyset `cursor`) | events:read |
| PATCH | `/threats/{id}` | threats:manage (analyst+) |
| GET | `/notifications`; POST `/notifications/{id}/read` | notifications:read |
| GET | `/audit-logs` (admin+), `/audit-logs/verify` (owner) | audit:read / org:manage |

Roles: `viewer` ⊂ `analyst` ⊂ `admin` ⊂ `owner`.

**Agents** (Bearer = device access token)

| Method | Path | Notes |
|---|---|---|
| POST | `/agent/enroll` | enrolment token → `device_id` + `device_secret` (shown once) |
| POST | `/agent/token` | device id + secret → 30-min device JWT |
| POST | `/agent/rotate-credential` | new secret; old secret and tokens stop working |
| POST | `/agent/heartbeat` | reports observed protection state; returns policy version |
| GET | `/agent/policy` | effective policy (device override, else group) |
| PUT | `/agent/inventory` | full software snapshot (replace) |
| POST | `/agent/events`, `/agent/network-events` | idempotent batches (≤500) keyed by `client_event_id` |
| POST | `/agent/scans` | completed scan with non-clean results; idempotent on `client_scan_id` |

Example enrolment:

```bash
curl -X POST $API/api/v1/agent/enroll -H 'content-type: application/json' -d '{
  "enrollment_token":"cfe_...","platform":"windows","hostname":"WS-01",
  "os_name":"Windows 11 Pro","os_version":"10.0.26200","agent_version":"0.1.0"}'
```

## Known limitations (tracked in docs/architecture/10-risk-assessment.md)

* JWTs are HS256 (rotation supported); EdDSA + KMS and mTLS device certificates are Phase 8.
* Audit chain is tamper-evident, not tamper-proof against a DB superuser; external anchoring is Phase 8.
* CVE, update and ML tables exist but nothing writes to them yet (Phases 5–6).
* Threat status changes in the portal are recorded server-side; pushing actions (quarantine/restore) to devices arrives with the agents.
