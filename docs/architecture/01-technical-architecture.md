# 1. Technical architecture

Status: **Phase 1 deliverable.** Describes the target system. Section "Implementation status" at the end says exactly what exists today.

## 1.1 System context

```mermaid
flowchart LR
    subgraph Endpoints
        W[Windows Agent<br/>service + minifilter + UI]
        A[Android App<br/>Compose + WorkManager + VpnService]
    end
    subgraph Cloud["CYBERFORT backend (Docker / Kubernetes)"]
        GW[TLS load balancer]
        API[FastAPI API<br/>stateless replicas]
        WK[Celery workers<br/>CVE sync, matching, packaging]
        BEAT[Celery beat<br/>schedules]
        PG[(PostgreSQL)]
        RD[(Redis<br/>rate limits, queues, cache)]
        OBJ[(Object storage<br/>signed update artifacts)]
        SBX[Isolated sandbox cluster<br/>separate network + account]
    end
    subgraph Feeds["Authoritative intelligence sources"]
        NVD[NVD CVE API 2.0]
        KEV[CISA KEV]
        EPSS[FIRST EPSS]
        OSV[OSV.dev]
        MSRC[MSRC CVRF]
        ASB[Android Security Bulletins]
    end
    Admin[Admin portal<br/>browser] --> GW
    W -- HTTPS, device JWT --> GW
    A -- HTTPS, device JWT --> GW
    W -- download signed packages --> OBJ
    A -- download signed packages --> OBJ
    GW --> API --> PG
    API --> RD
    WK --> PG
    WK --> RD
    WK --> OBJ
    BEAT --> RD
    WK -- pull, incremental --> Feeds
    API -- submit sample (opt-in) --> SBX
```

## 1.2 Architectural principles

| Principle | Consequence |
|---|---|
| **Endpoint decides, server informs** | Detection runs locally (signatures, YARA, heuristics, ML) so protection works offline. The backend distributes content and receives reports; it never fabricates verdicts. |
| **Use only documented OS interfaces** | Windows: Filter Manager minifilter, ETW, WFP, WMI, Windows Update Agent API, AMSI. Android: PackageManager, VpnService, WorkManager, Play Integrity, Android Enterprise DPC APIs. No kernel hooks, no SSDT patching, no root-only features in the consumer app. |
| **Co-exist with OS protection** | CYBERFORT registers through Windows Security Center as an AV only once it is MVI-signed and tested; until then it runs *alongside* Microsoft Defender and never disables it. On Android it complements Play Protect. |
| **Everything that changes behaviour is signed** | Signature sets, YARA, policies, ML models and app binaries ship as Ed25519-signed manifests with monotonic versions (anti-rollback). |
| **Least privilege everywhere** | Kernel driver does interception only; parsing/scanning happens in a user-mode service; UI runs unprivileged; backend containers run as non-root, read-only filesystem. |
| **Tenant isolation** | Every row is reachable only through an `organisation_id`; APIs return 404 (not 403) for other tenants' objects. |
| **Evidence over assertion** | Every detection stores method, confidence and explanation; every vulnerability match stores the CPE criterion and the version comparison that matched. |

## 1.3 Backend logical architecture

```mermaid
flowchart TB
    subgraph API["app/ (FastAPI)"]
        R1[routes/auth] --> S1[services/auth]
        R2[routes/agent] --> S2[services/inventory]
        R3[routes/admin] --> S3[services/audit]
        S4[services/retention]
        C1[core/security<br/>argon2id, JWT, secrets]
        C2[core/rbac]
        C3[core/ratelimit<br/>Redis/memory]
        C4[core/logging<br/>JSON + request id]
    end
    subgraph Later["Later phases (planned modules)"]
        CVE[intel/cve_sync<br/>NVD, KEV, EPSS, OSV]
        MATCH[intel/matcher<br/>CPE + version ranges]
        RISK[intel/risk<br/>prioritisation]
        UPD[updates/publisher<br/>sign, stage, rollout]
        ML[ml/registry<br/>validation gates]
    end
    API --> DB[(PostgreSQL via SQLAlchemy 2 + Alembic)]
    Later --> DB
```

### Authentication model

* **Users**: email + password (argon2id, 64 MiB, t=3). Short-lived access JWT (15 min, HS256 with key id for rotation) + opaque refresh token (14 days, single-use, rotated; reuse of a spent token revokes the whole token family). Lockout after 5 failures for 15 minutes; per-IP rate limits. Password change, role change or deactivation invalidates live access tokens through a credential-epoch claim.
* **Devices**: an admin creates an **enrolment token** (hashed, expiring, limited uses). The installer exchanges it for a **device id + 256-bit device secret** (returned once, only SHA-256 stored). The agent stores the secret with DPAPI (machine scope, service-only ACL) on Windows or a Keystore-wrapped key on Android and exchanges it for a 30-minute device JWT. Revocation and credential rotation take effect on the next request.
* **Planned hardening (Phase 8)**: mTLS device certificates issued at enrolment, key attestation (Android Key Attestation / TPM-backed keys on Windows), asymmetric JWT signing (EdDSA) with JWKS.

### Data flow: agent → backend

1. `POST /agent/token` → device JWT.
2. `POST /agent/heartbeat` → reports protection state *as observed by the agent*; receives current policy id/version.
3. `PUT /agent/inventory` → full software snapshot (replace semantics; drives CVE matching).
4. `POST /agent/events`, `/agent/network-events` → idempotent batches keyed by `client_event_id`, so offline queues can be replayed safely.
5. `POST /agent/scans` → completed scan session with only non-clean results; threats create notifications for high/critical severity.

## 1.4 Endpoint architecture (summary; see document 5 for diagrams)

* **Windows**: `CyberfortSvc` (C#/.NET 10, LocalSystem, protected-process-light once MVI-eligible) hosts the scan engine (Rust, via C ABI), ETW consumers, WFP callouts (user-mode filters first), quarantine vault, update client and local SQLite. `cyberfort.sys` minifilter sends pre-create/post-write notifications to the service via a filter communication port with timeouts and fail-open policy. WinUI 3 dashboard talks to the service over an ACL'd named pipe.
* **Android**: Kotlin app with Room, WorkManager jobs (scheduled scans, intel sync), `VpnService` local DNS filter (no TLS interception), PackageManager-based app assessment, APK static analysis of files the user selects through the Storage Access Framework, Play Integrity verdicts, optional Android Enterprise device-owner mode.

## 1.5 Scalability

* API replicas are stateless; Redis provides shared rate limiting (required in production — enforced at startup).
* Ingest endpoints are batch + idempotent (`ON CONFLICT DO NOTHING`), one round trip per batch.
* `security_events` and `network_events` are append-only with time-ordered indexes and keyset pagination; at >50M rows they become monthly range partitions (`pg_partman`) so retention becomes `DROP PARTITION`.
* Sizing assumption for 10,000 devices: 1 heartbeat/5 min ≈ 33 req/s, events ≈ 2–5 batches/device/hour ≈ 15 req/s. Two API replicas (4 workers each) and a 4 vCPU Postgres handle this with headroom; load testing is a Phase 8 gate.

## 1.6 Implementation status (December 2026)

| Area | Status |
|---|---|
| Backend: auth, RBAC, device enrolment, security APIs, audit chain, retention, migrations | **Implemented and tested** (`backend/`, 49 automated tests against PostgreSQL + Redis) |
| Database schema for all 25 spec tables + 5 supporting tables | **Implemented** (migration `0001`); tables for CVE/updates/ML have no writers yet |
| CVE sync, matching, prioritisation, patch orchestration | Not started (Phase 5) |
| Signed update publisher/verifier | Not started (Phase 5/8); schema ready |
| Windows agent, minifilter, Rust engine | Not started (Phase 3) |
| Android app | Not started (Phase 4) |
| ML models | Pipeline, engine evaluator and approval registry implemented (Phase 6); no trained model shipped (needs a licensed dataset) |
| Admin portal UI | Implemented (Phase 7, `portal/`), tested end to end against the real backend |
