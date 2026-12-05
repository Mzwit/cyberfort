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
pytest          # 65 tests
CYBERFORT_LIVE_FEEDS=1 pytest tests/test_live_feeds.py   # needs internet access to NVD/CISA/FIRST/OSV
ruff check app tests
```

Covered: migrations (all spec tables, up/down round trip, model/migration drift, CHECK constraints), registration/login/lockout, refresh-token rotation and reuse detection, token invalidation on password/role change, `alg=none` and tampered tokens, RBAC and tenant isolation, enrolment token expiry/revocation/single use, device credential rotation and revocation, idempotent event/scan ingestion, input validation (future timestamps, bad hashes, URLs in network events), inventory snapshot replacement, keyset pagination, audit hash chain (detects edits and deletions), rate limiting (memory and Redis), retention, production config guards, health checks.

Vulnerability intelligence (`tests/test_intel.py`, using real NVD/KEV/OSV records in `tests/fixtures/intel/`):
- version comparison, including refusing to guess on unparseable versions;
- CPE parsing;
- Windows OS matching by exact build (CVE-2024-38063 affects 10.0.19045.4651 but not .4780);
- Firefox rapid-release vs ESR ranges (CVE-2023-4863);
- name-only identification limited to `needs_review` (Log4j);
- Android matching by version, patch level, chipset vendor and Pixel-only entries;
- KEV/EPSS enrichment surviving NVD updates;
- NVD 120-day windowing and paging;
- rejected CVEs removed;
- sync failures keep the cursor;
- API RBAC and tenant isolation;
- operator decisions surviving re-matching;
- signed-content verification, anti-rollback and staged rollout;
- a Rust-signed package verifying in Python.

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
| `NVD_API_KEY` | unset (public rate limit: 5 requests / 30 s) |
| `CONTENT_PUBLIC_KEYS` | `{}`. JSON map key_id→Ed25519 public key hex for `content-publish` |

## Operations

* `python -m app.cli retention` — run daily (cron/systemd timer).
* `python -m app.cli intel-scheduler` — feed sync + matching loop (compose service `intel`): KEV daily, NVD every 2 h, OSV Android daily, EPSS daily, matching every 2 h. One-off: `intel-sync {nvd,kev,epss,android,all}`, `intel-match`.
* `python -m app.cli content-publish --file x.pkg --url https://… [--platform android] [--rollout 10]` — verifies a package signed offline by `cfscan sign` and registers it (monotonic versions, deterministic staged rollout). The backend never holds signing keys.
* `python -m app.cli android-rules --out cve_rules.json` — content for the Android `cve_rules` package (sign offline, then `content-publish`).
* `python -m app.cli verify-audit` — exit code 2 if the audit chain is broken.
* Logs are JSON lines on stdout with `request_id` (also returned as `X-Request-ID`).

## API

Base path `/api/v1`. Full schema: [`../docs/api/openapi.json`](../docs/api/openapi.json).

Vulnerability endpoints (Phase 5):
- `GET /vulnerabilities?status=open|affected|needs_review|mitigated|patched&device_id=&kev_only=&min_risk=` lists findings, with KEV-listed first and then by risk.
- `PATCH /vulnerabilities/{id}` sets `mitigated` or `needs_review` and requires a note (analyst+, audited).
- `GET /cves/{id}` returns CVE details with affected products, KEV and EPSS.
- `GET /intel/sources` shows feed sync health.
- `GET /agent/content` is for agents: the latest released signed package per component in the device's rollout bucket.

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
* MSRC CVRF (KB-level Windows remediation text) and OSV per-package queries are not implemented yet; ML tables are unused until Phase 6.
* Installed-software identification uses a reviewed alias table plus agent-supplied CPEs; unknown products are not matched (no fuzzy matching), so coverage grows as the table grows.
* Threat status changes in the portal are recorded server-side; pushing actions (quarantine/restore) to devices arrives with the agents.
