# 4. Database entity–relationship design

PostgreSQL 16. Implemented in `backend/app/models/` and migration `backend/alembic/versions/0001_initial_schema.py`. All 25 tables from the brief exist, plus `refresh_tokens`, `enrollment_tokens`, `device_groups` and `cve_patches` (join table).

## 4.1 Identity, devices and policy

```mermaid
erDiagram
    organisations ||--o{ users : has
    organisations ||--o{ devices : owns
    organisations ||--o{ device_groups : has
    organisations ||--o{ device_policies : defines
    organisations ||--o{ enrollment_tokens : issues
    users ||--o{ refresh_tokens : holds
    device_platforms ||--o{ devices : "runs"
    device_groups ||--o{ devices : contains
    device_policies ||--o{ device_groups : "applied to"
    device_policies ||--o{ devices : "overrides"
    devices ||--o{ installed_software : reports

    organisations {
        uuid id PK
        string slug UK
        string name
    }
    users {
        uuid id PK
        uuid organisation_id FK
        string email UK
        text password_hash "argon2id"
        string role "owner|admin|analyst|viewer"
        int failed_login_count
        timestamptz locked_until
        timestamptz password_changed_at
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        string token_hash UK "sha256"
        uuid family_id
        timestamptz used_at
        timestamptz revoked_at
    }
    enrollment_tokens {
        uuid id PK
        uuid organisation_id FK
        string token_hash UK
        int max_uses
        int use_count
        timestamptz expires_at
    }
    device_platforms {
        int id PK
        string code UK "windows|android"
        string min_supported_os
    }
    devices {
        uuid id PK
        uuid organisation_id FK
        int platform_id FK
        uuid group_id FK
        uuid policy_id FK
        string credential_hash
        string status "active|revoked"
        jsonb security_state
        timestamptz last_seen_at
    }
    device_policies {
        uuid id PK
        string name
        int version
        jsonb settings
    }
    installed_software {
        uuid id PK
        uuid device_id FK
        string software_key
        string normalized_vendor
        string normalized_product
        string version
        string cpe23
    }
```

## 4.2 Detection, events and audit

```mermaid
erDiagram
    devices ||--o{ scan_sessions : runs
    scan_sessions ||--o{ scan_results : produces
    scan_results ||--o| detected_threats : raises
    devices ||--o{ detected_threats : has
    detected_threats ||--o{ quarantined_files : "quarantined as"
    devices ||--o{ security_events : emits
    devices ||--o{ network_events : emits
    organisations ||--o{ audit_logs : scopes
    organisations ||--o{ notifications : receives
    threat_intelligence_sources ||--o{ malware_signatures : supplies
    threat_intelligence_sources ||--o{ yara_rules : supplies

    scan_sessions {
        uuid id PK
        uuid device_id FK
        string client_scan_id "idempotency"
        string scan_type
        int objects_scanned
        int threats_found
        string signature_version
    }
    scan_results {
        uuid id PK
        uuid scan_session_id FK
        string verdict "suspicious|malicious|error"
        string detection_method
        float confidence
        text explanation
    }
    detected_threats {
        uuid id PK
        uuid device_id FK
        string severity
        string detection_method
        float confidence "0..1 CHECK"
        string status
    }
    quarantined_files {
        uuid id PK
        uuid device_id FK
        uuid threat_id FK
        string sha256
        string status
    }
    security_events {
        bigint id PK
        uuid organisation_id FK
        uuid device_id FK
        string client_event_id "unique per device"
        string severity
        timestamptz occurred_at
    }
    network_events {
        bigint id PK
        uuid device_id FK
        string remote_host "no URLs"
        int remote_port
        string verdict
        string risk
    }
    audit_logs {
        bigint id PK
        string actor_type
        string action
        jsonb details
        string prev_hash
        string entry_hash UK
    }
    malware_signatures {
        bigint id PK
        string sha256
        int signature_set_version
        timestamptz revoked_at
    }
    yara_rules {
        bigint id PK
        string name
        int ruleset_version
        text rule_text
    }
    notifications {
        uuid id PK
        uuid organisation_id FK
        uuid user_id FK
        string severity
        timestamptz read_at
    }
```

## 4.3 Vulnerability intelligence, updates and ML

```mermaid
erDiagram
    threat_intelligence_sources ||--o{ cve_records : supplies
    cve_records ||--o{ cve_affected_products : "affects"
    cve_records ||--o{ cve_patches : "fixed by"
    security_patches ||--o{ cve_patches : fixes
    cve_records ||--o{ vulnerability_assessments : "assessed in"
    devices ||--o{ vulnerability_assessments : has
    installed_software ||--o{ vulnerability_assessments : "matched by"
    vulnerability_assessments ||--o{ vulnerability_remediations : "remediated by"
    security_patches ||--o{ vulnerability_remediations : uses
    update_packages ||--o{ update_history : "installed as"
    devices ||--o{ update_history : records
    update_packages ||--o| ai_models : ships

    cve_records {
        string cve_id PK "CHECK CVE-YYYY-N"
        float cvss_score
        string severity
        string attack_vector
        bool in_cisa_kev
        float epss_score
        string content_hash
    }
    cve_affected_products {
        bigint id PK
        string cve_id FK
        string vendor
        string product
        string cpe23_criteria
        string version_start_including
        string version_end_excluding
    }
    security_patches {
        uuid id PK
        string patch_identifier "KB / fixed version"
        string official_source_url
        string install_mechanism
        string expected_sha256
        string signer_subject
    }
    vulnerability_assessments {
        uuid id PK
        uuid device_id FK
        string cve_id FK
        uuid installed_software_id FK
        string status
        jsonb match_evidence
        float risk_score
        jsonb risk_factors
    }
    vulnerability_remediations {
        uuid id PK
        uuid assessment_id FK
        string status
        uuid approved_by FK
        string recovery_point_ref
    }
    update_packages {
        uuid id PK
        string component
        string channel
        bigint version "monotonic"
        string sha256
        text manifest_signature
        int rollout_percent
    }
    update_history {
        bigint id PK
        uuid device_id FK
        uuid package_id FK
        string result
    }
    ai_models {
        uuid id PK
        string name
        string version
        jsonb metrics
        string status "candidate..released"
    }
```

## 4.4 Integrity rules

* Enumerations are `CHECK` constraints (portable, migration-friendly) — e.g. role, severity, verdict, threat status, update component.
* Idempotency: `UNIQUE(device_id, client_event_id)` on both event tables, `UNIQUE(device_id, client_scan_id)` on scans.
* Anti-downgrade: `UNIQUE(component, channel, version)` on `update_packages`; agents refuse versions ≤ installed.
* Naming convention for constraints is fixed in `models/base.py` so future migrations are deterministic.
* Deleting a device cascades to its telemetry; audit rows keep `organisation_id` (SET NULL on org delete) so history survives.

## 4.5 Indexes (non-exhaustive)

| Table | Index | Serves |
|---|---|---|
| `security_events` | `(organisation_id, occurred_at)`, `(device_id, occurred_at)`, `received_at` | Event timeline, keyset pagination, retention |
| `network_events` | `(device_id, occurred_at)` | Device network timeline |
| `devices` | `(organisation_id, status)`, `last_seen_at` | Fleet lists, stale-device detection |
| `installed_software` | `(normalized_vendor, normalized_product)` | CVE matching join |
| `cve_affected_products` | `(vendor, product)`, `cve_id` | CVE matching |
| `cve_records` | `last_modified_at`, `in_cisa_kev` | Incremental sync, KEV dashboards |
| `vulnerability_assessments` | `(device_id, status, risk_score)` | "Top risks on this device" |
| `audit_logs` | `(organisation_id, created_at)`, `action` | Audit search |
| `malware_signatures` | `sha256` | Lookup / dedupe |

## 4.6 Retention policy (configurable via env)

| Data | Default | Mechanism |
|---|---|---|
| `security_events` | 180 days | `python -m app.cli retention` (daily); partitions later |
| `network_events` | 30 days (privacy-minimising) | same |
| `notifications` | 90 days | same |
| `audit_logs` | 365 days | same; purge is itself audited; chain verification tolerates a purged prefix |
| expired `refresh_tokens` | 1 day after expiry | same |
| Scan sessions/threats/inventory | life of device | deleted with device |
