# 2. Module breakdown

Each module lives in its own directory with its own README and tests (see document 3). "Owner" is the engineering discipline from the brief.

## 2.1 Backend (`backend/`, Python 3.13, FastAPI)

| Module | Responsibility | Key interfaces | Phase | Status |
|---|---|---|---|---|
| `core/config` | Env-driven settings; refuses insecure secrets in production | `Settings` | 2 | Done |
| `core/security` | argon2id hashing, secret generation, JWT issue/verify with key rotation | `hash_password`, `create_access_token`, `decode_access_token` | 2 | Done |
| `core/rbac` | Roles owner/admin/analyst/viewer → permissions | `Perm`, `has_perm`, `can_assign_role` | 2 | Done |
| `core/ratelimit` | Fixed-window limiter (Redis in prod, memory in dev/test) | `check(scope, identity, spec)` | 2 | Done |
| `core/logging` | JSON logs with request ids | `request_id_var` | 2 | Done |
| `services/auth` | Password policy, refresh rotation + reuse detection | `issue_tokens`, `rotate_refresh` | 2 | Done |
| `services/audit` | Hash-chained, append-only audit log + verifier | `record`, `verify_chain` | 2 | Done |
| `services/inventory` | Software normalisation and snapshot replace | `replace_snapshot` | 2 | Done |
| `services/retention` | Time-based purge per table | `purge` | 2 | Done |
| `routes/auth`, `routes/agent`, `routes/admin` | HTTP API (36 operations) | OpenAPI at `/openapi.json` | 2 | Done |
| `intel/sources/*` | NVD, KEV, EPSS, OSV, MSRC, Android bulletin clients with retry/backoff/rate limits | `fetch_since(cursor)` | 5 | Planned |
| `intel/normalise` | Map feeds → `cve_records`, `cve_affected_products`; dedupe by content hash | | 5 | Planned |
| `intel/matcher` | CPE + version-range matching against `installed_software`, Android patch level, Windows build/KB | `assess(device)` | 5 | Planned |
| `intel/risk` | Explainable risk score (CVSS, KEV, EPSS, exposure, criticality, patch, mitigations) | `score(assessment)` | 5 | Planned |
| `updates/publisher` | Build, sign (Ed25519, HSM/KMS-held key), stage and roll out content packages | | 5 | Planned |
| `ml/registry` | Model metadata, validation gates, approval workflow | `model-register`, `model-approve` CLI | 6 | Implemented (`backend/app/services/model_registry.py`) |
| `workers/` | Celery tasks + beat schedule | | 5 | Planned |

## 2.2 Shared detection engine (`engines/scan-core/`, Rust)

| Module | Responsibility | Phase |
|---|---|---|
| `hash` | Streaming SHA-256 with mmap, size limits, hash cache keyed by (volume id, file id, USN/mtime) | 3 |
| `sigdb` | Signed signature set loader; sorted hash table + Bloom filter for O(1) lookups offline | 3 |
| `yara` | YARA-X (Rust) rule compilation and scanning with per-file timeout | 3 |
| `clamav` | Optional: load ClamAV `.hdb/.hsb/.ndb` via libclamav (GPLv2 — separate process to keep licence boundary) | 3 |
| `pe` / `apk` / `script` | Static parsers (goblin, zip/dex parsers) producing heuristic features | 3/4 |
| `heuristics` | Rule-based scoring with explanations and confidence | 3 |
| `ffi` | C ABI for .NET (P/Invoke) and JNI for Android | 3/4 |

## 2.3 Windows agent (`agents/windows/`)

| Module | Tech | Responsibility | Phase |
|---|---|---|---|
| `driver/cyberfort-minifilter` | C++, WDK, KMDF-style minifilter | Pre-create/cleanup callbacks, filter port, timeouts, fail-open, altitude in FSFilter Anti-Virus range (assigned by Microsoft) | 3 |
| `service/Cyberfort.Service` | .NET 10 Worker Service | Scan orchestration, real-time queue, quarantine, scheduled scans, update client, backend sync | 3 |
| `service/Telemetry` | ETW (Microsoft-Windows-Kernel-Process, Threat-Intelligence where entitled), WMI | Process/behaviour monitoring | 3 |
| `service/Ransomware` | .NET | Write-entropy + rename-rate detectors, canary files, VSS-deletion detection, protected folders | 3 |
| `service/Network` | WFP (user-mode filters, later callout driver), DNS ETW | Outbound blocking, IOC matching | 3/7 |
| `service/Vuln` | Registry Uninstall keys, MSI, AppX, Windows Update Agent API | Inventory + patch state | 5 |
| `ui/Cyberfort.App` | WinUI 3 | Dashboard (Overview, Protection, Threats, Vulnerabilities, Scan, Update, Reports) | 7 |
| `installer/` | WiX v5 MSI, signed | Install/uninstall, driver install via INF, service registration | 9 |

## 2.4 Android app (`agents/android/`)

| Module | Responsibility | Phase |
|---|---|---|
| `core-data` | Room DB, DataStore, Keystore-wrapped credentials | 4 |
| `scan-apps` | Installed app assessment: installer source, signing cert, permissions, target SDK, known-bad hashes/cert digests | 4 |
| `scan-apk` | APK static analysis for files the user picks (SAF) | 4 |
| `protect-web` | Local `VpnService` DNS filter against phishing/malware domain lists; no TLS interception | 4 |
| `assess-device` | Play Integrity, patch level vs bulletin, screen lock, developer options, unknown sources, Wi-Fi security | 4 |
| `sync` | WorkManager periodic intel sync with signature verification | 4 |
| `enterprise` | Optional device-owner/profile-owner DPC features via Android Management API | 4/7 |
| `ui` | Jetpack Compose dashboard | 7 |

## 2.5 Other

| Directory | Responsibility | Phase |
|---|---|---|
| `portal/` | Admin web portal (React + TypeScript) over the backend API | 7 |
| `sandbox/` | Isolated detonation (CAPE-style on dedicated hypervisor host, no route to prod) | 8 |
| `ml/` | Dataset manifests, training pipelines, evaluation reports | 6 |
| `deploy/` | Docker Compose, later Helm | 2/9 |
