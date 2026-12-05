# 3. Repository structure

Monorepo. Every module has its own directory, README and tests. Directories marked *(planned)* contain only a README describing the planned work, so nothing in the tree pretends to function before it does.

```
cyberfort/
├── README.md                     Overview, status, quick start
├── docs/
│   └── architecture/             The ten Phase 1 deliverables (this folder)
├── backend/                      Central security intelligence backend (Phase 2: implemented)
│   ├── app/
│   │   ├── core/                 config, db, security, rbac, ratelimit, logging
│   │   ├── models/               SQLAlchemy models (29 tables)
│   │   ├── schemas/              Pydantic request/response models with validation
│   │   ├── services/             auth, audit, inventory, retention
│   │   ├── api/routes/           auth, agent (device-facing), admin (portal-facing)
│   │   ├── cli.py                retention / verify-audit / create-owner
│   │   └── main.py               app factory, middleware, health checks
│   ├── alembic/                  migrations (0001 initial schema + seed data)
│   ├── tests/                    pytest suite against real PostgreSQL (+ Redis)
│   ├── Dockerfile
│   └── pyproject.toml
├── engines/
│   └── scan-core/                Rust detection engine (planned, Phase 3)
├── agents/
│   ├── windows/                  .NET service, WinUI app, minifilter driver, installer (planned, Phase 3)
│   └── android/                  Kotlin/Compose app (planned, Phase 4)
├── portal/                       Admin web portal (planned, Phase 7)
├── ml/                           Datasets manifests, training, evaluation (planned, Phase 6)
├── sandbox/                      Isolated analysis environment (planned, Phase 8)
├── deploy/
│   ├── docker-compose.yml        db, redis, one-shot migrate, api (hardened container)
│   └── .env.example
└── .github/workflows/
    └── backend-ci.yml            lint, tests on Postgres, pip-audit, CycloneDX SBOM
```

Conventions

* Branches: `main` protected; feature branches + PR with CI required.
* Versioning: SemVer per deployable (backend, windows agent, android app); content packages use monotonic integers.
* Each module README states: purpose, status, how to build, how to test, platform limitations.
* Secrets never live in the repo; `.env` files are git-ignored.
