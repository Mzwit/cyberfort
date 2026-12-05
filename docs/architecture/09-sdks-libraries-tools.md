# 9. Required SDKs, libraries and tools

Versions are minimums known current as of December 2026; pin exact versions in lockfiles.

## Backend (in use now)
| Item | Purpose | Licence |
|---|---|---|
| Python 3.13 | Runtime | PSF |
| FastAPI, Starlette, Uvicorn | HTTP API | MIT / BSD |
| SQLAlchemy 2, Alembic | ORM, migrations | MIT |
| psycopg 3 | PostgreSQL driver | LGPL-3.0 |
| Pydantic 2, pydantic-settings, email-validator | Validation, config | MIT / CC0 |
| PyJWT | JWT | MIT |
| argon2-cffi | Password hashing | MIT |
| redis-py | Rate limiting, later Celery broker | MIT |
| pytest, httpx, ruff | Tests, lint | MIT |
| PostgreSQL 16, Redis 7 | Data stores | PostgreSQL / RSALv2-SSPL (Redis 7.4+; use Valkey if licence is a concern) |
| Docker, GitHub Actions, pip-audit, CycloneDX | Build, CI, dependency scan, SBOM | Apache-2.0 |

## Backend (Phase 5+)
Celery 5, `httpx` with retries (tenacity), `cryptography` (Ed25519), `packaging`/`univers` (version comparison), `cpe` parsing, OpenTelemetry, Prometheus client, Sentry (self-hosted).

## Detection engine
Rust stable, `yara-x` (BSD-3), `goblin` (PE/ELF), `sha2`, `memmap2`, `zip`, `dex` parsing crate or custom, `cbindgen` for C header. Optional libclamav (GPL-2.0, isolate in separate process). ONNX Runtime (MIT) for inference.

## Windows
Visual Studio 2022 17.x, .NET 10 SDK (LTS), Windows App SDK / WinUI 3, Windows SDK + **WDK** matching target builds, Windows HLK, Driver Verifier, WiX Toolset v5, `Microsoft.Data.Sqlite`, `Microsoft.Diagnostics.Tracing.TraceEvent` (ETW), CsWin32 (P/Invoke generation), Authenticode signing via Azure Trusted Signing or EV certificate; Microsoft Partner Center account for driver attestation; MVI membership for ELAM/PPL/Security Center.

## Android
Android Studio (current stable), AGP 8.x, Kotlin 2.x, compileSdk/targetSdk 36 (required by Google Play for new apps and updates since 31 Aug 2026), minSdk 29, Jetpack Compose (BOM), Room, WorkManager, DataStore, Hilt, Retrofit + OkHttp (certificate pinning), kotlinx.serialization, Play Integrity API, Android Management API (enterprise), NDK + `cargo-ndk` for the Rust engine, Robolectric, Espresso, Macrobenchmark.

## ML
Python, scikit-learn, XGBoost/LightGBM, PyTorch (only if justified), SHAP for explanations, MLflow for experiment tracking, `skl2onnx`/`onnxmltools`. Datasets only with clear licences (EMBER, SOREL-20M metadata/features, AndroZoo with academic agreement, VirusShare with terms) — samples stay in the isolated lab.

## Security testing
EICAR test file, AMTSO feature-check pages, OWASP ZAP, Semgrep, Bandit, Trivy (container), `cargo-audit`, `dotnet list package --vulnerable`, MobSF (Android static), Frida (authorised testing of our own app only), harmless ransomware simulators (e.g. scripted bulk-encrypt of a temp folder of generated files).
