# CYBERFORT admin portal (Phase 7)

Web console over the backend API (`/api/v1`). It is built with React, TypeScript and Vite. Its API
types are generated from [`docs/api/openapi.json`](../docs/api/openapi.json), so a backend schema
change that the portal does not handle fails the type check.

## What it shows

| Page | Contents | Role needed |
|---|---|---|
| Overview | Counts from `GET /dashboard/summary`: devices, stale devices, protection off, integrity, active threats, open and KEV-listed CVEs, scans, top-priority findings | viewer |
| Devices / device detail | Reported protection state (shown as "not reported" when the agent did not send a value), software, scans, threats, open CVEs. Group and policy assignment and revocation need admin | viewer |
| Threats | Agent detections with method, confidence and explanation. Mark removed, allow or reopen, with a note that goes into the audit log | viewer (actions: analyst) |
| Vulnerabilities | Prioritised CVE findings (KEV first, then risk), with match evidence and risk factors. Mark mitigated, with a required note | viewer (actions: analyst) |
| Events, Notifications | Security events (cursor paging), notifications | viewer |
| Users | List, add, change role, disable | analyst can read; admin manages |
| Enrolment | Create tokens (shown once), see uses and expiry, revoke | admin |
| Groups & policies | Policies with every agent setting, groups | admin |
| Content & intel | Feed health, signed content packages, ML model registry with gate results | admin |
| Audit log | Hash-chained log with filtering and chain verification | admin |

There is deliberately **no overall "security score"**. The portal shows the facts behind any such
number instead: what was reported, when, and what is missing.

## Security notes

- The access token is kept only in memory. The refresh token is an **httpOnly, SameSite=Strict
  cookie** scoped to `/api/v1/auth`, so page scripts (and any XSS bug) cannot read it. The backend
  accepts that cookie only on requests that carry the `X-Cyberfort-Session: cookie` header, which
  blocks cross-site request forgery. Refresh tokens are single-use: reusing one revokes the whole
  session family. Sign-out revokes every refresh token and clears the cookie. API clients that do
  not send the header keep the plain JSON token mode.
- In production, nginx serves the portal and the API from the same origin, so no CORS is needed. It
  sends a strict CSP (`script-src 'self'`, no inline scripts), `frame-ancestors 'none'`,
  `nosniff` and `no-referrer`. See [`nginx.conf`](nginx.conf).
- Navigation hides what a role cannot use, but the API enforces every permission.

## Development

```bash
npm ci
CYBERFORT_BACKEND=http://127.0.0.1:8000 npm run dev   # proxies /api to the backend
npm run typecheck && npm test                          # 8 unit tests
npm run gen:api                                        # after backend API changes (backend/scripts/export_openapi.py first)
```

End-to-end tests start a real backend on a fresh PostgreSQL database
(`CYBERFORT_E2E_ADMIN_URL`). They seed a device through the agent API, then drive the portal in
Chromium:

```bash
CYBERFORT_PYTHON=../backend/.venv/bin/python npx playwright test
```

Production: `docker compose up` in `deploy/` serves the portal at http://127.0.0.1:8080.
