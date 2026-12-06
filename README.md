# CYBERFORT

AI-assisted endpoint security platform for Windows 10/11 and Android, with a central security-intelligence backend.

## Status (December 2026)

| Component | State |
|---|---|
| Architecture and design (Phase 1) | Done: [`docs/architecture/`](docs/architecture/) |
| Backend foundation (Phase 2): auth, RBAC, device enrolment, security APIs, audit trail, migrations | **Implemented and tested** — [`backend/`](backend/) |
| Scan engine (Phase 3a): signed content, hash signatures, YARA-X, PE heuristics, quarantine, ransomware detector | **Implemented and tested** on Linux and Windows (CI) — [`engines/scan-core/`](engines/scan-core/) |
| Windows agent (Phase 3b) | **Implemented and tested** (14 tests incl. live backend E2E; CI on Windows) — [`agents/windows/`](agents/windows/) |
| Windows minifilter driver (Phase 3c) | Source only, **not compiled or signed** — [`agents/windows/driver/`](agents/windows/driver/) |
| Android (Phase 4) | Shared core **implemented and tested** (32 tests); app builds and passes lint in CI, **not yet run on a device** — [`agents/android/`](agents/android/) |
| CVE intelligence (Phase 5): NVD, CISA KEV, FIRST EPSS, OSV Android bulletins, matcher, risk scoring, signed content publishing | **Implemented and tested** on real CVE records (16 tests); live feeds checked in CI — [`backend/app/intel/`](backend/app/intel/) |
| ML (Phase 6): static PE features + tree-ensemble evaluator in the engine, training/evaluation/export pipeline, model registry with owner approval | **Pipeline implemented and tested** (engine matches LightGBM to <1e-12). **No model is shipped**: none has been trained on real data yet, because that needs a dataset licensed for commercial use — [`ml/`](ml/) |
| Admin portal (Phase 7): overview dashboard, devices, threats, vulnerabilities, events, users, enrolment, policies, content/feeds/model registry, audit log | **Implemented and tested** (8 unit tests, 3 browser end-to-end tests against the real backend) — [`portal/`](portal/) |
| Hardening (Phase 8): httpOnly refresh-cookie sessions, request body cap, schema hidden in production, MSRC CVRF ingestion (KB + fixed build), Play Integrity verdict endpoint, device key binding | **Implemented and tested** (mTLS not implemented, by design); see [`docs/architecture/11-hardening.md`](docs/architecture/11-hardening.md) |
| Packaging (Phase 9): Windows MSI, Android release build, container images, SBOMs, checksums, draft releases | **Implemented**; MSI install/scan/uninstall tested on Windows CI. Code signing needs your certificates — see [`docs/operations/deployment.md`](docs/operations/deployment.md) |
| Consumer edition: public website, free trial, licence keys, `CyberfortSetup.exe`, tray app, daily signed updates | **Implemented**; backend tested, installer built and install-tested in Windows CI. Going live needs your accounts: [`docs/operations/go-live.md`](docs/operations/go-live.md) |
| Sandbox (dynamic analysis) | Not started. |

Nothing in this repository fabricates detections or security status. The backend stores only what agents report.

## Quick start (backend)

```bash
cd deploy
cp .env.example .env   # set POSTGRES_PASSWORD and CYBERFORT_JWT_SECRET
docker compose up --build
# API: http://127.0.0.1:8000  (OpenAPI UI at /docs when not in production mode)
```

Run the tests: see [`backend/README.md`](backend/README.md).

## Documentation

1. [Technical architecture](docs/architecture/01-technical-architecture.md)
2. [Module breakdown](docs/architecture/02-module-breakdown.md)
3. [Repository structure](docs/architecture/03-repository-structure.md)
4. [Database ERD](docs/architecture/04-database-erd.md)
5. [Windows and Android component diagrams](docs/architecture/05-component-diagrams.md)
6. [CVE intelligence workflow](docs/architecture/06-cve-workflow.md)
7. [Secure update workflow](docs/architecture/07-secure-update-workflow.md)
8. [Roadmap](docs/architecture/08-roadmap.md)
9. [SDKs, libraries and tools](docs/architecture/09-sdks-libraries-tools.md)
10. [Risk assessment](docs/architecture/10-risk-assessment.md)
11. [Hardening (Phase 8)](docs/architecture/11-hardening.md)
12. [Deployment and packaging (Phase 9)](docs/operations/deployment.md)
13. [Free online hosting (Render + Neon)](docs/operations/free-hosting.md)
14. [Going live: website, trial, licences, daily updates](docs/operations/go-live.md)
- [API reference (OpenAPI)](docs/api/openapi.json) and [backend API guide](backend/README.md#api)
