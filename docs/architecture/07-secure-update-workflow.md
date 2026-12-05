# 7. Secure automatic update workflow

Applies to signatures, YARA, policies, reputation lists, CVE matching rules, ML models and application binaries.

```mermaid
sequenceDiagram
    autonumber
    participant Eng as Content engineer
    participant CI as Build pipeline (isolated)
    participant KMS as HSM / cloud KMS (offline root, online signing key)
    participant BE as Backend (update_packages)
    participant CDN as Object storage / CDN
    participant AG as Agent

    Eng->>CI: Merge reviewed content (2-person review)
    CI->>CI: Build package, run regression corpus<br/>(EICAR + clean-file false-positive set)
    CI->>KMS: Sign manifest {component, channel, version, sha256, size, min_agent, expiry}
    KMS-->>CI: Ed25519 signature (key id)
    CI->>CDN: Upload artifact (immutable path)
    CI->>BE: Register package status=staged, rollout 0%
    BE->>BE: Admin promotes: canary 1% → 10% → 50% → 100%<br/>(auto-pause on error-rate threshold)
    AG->>BE: Check updates (device JWT, current versions)
    BE-->>AG: Manifest + signature if device in rollout cohort
    AG->>AG: Verify signature with pinned public keys<br/>Reject if version ≤ installed (anti-downgrade)<br/>Reject if manifest expired (anti-freeze)
    AG->>CDN: Download artifact
    AG->>AG: Verify sha256 + size, unpack to inactive slot B
    AG->>AG: Self-test (load rules, scan EICAR, scan clean set)
    alt self-test passes
        AG->>AG: Atomically switch A→B, keep A for rollback
        AG->>BE: update_history result=installed
    else fails
        AG->>AG: Keep slot A active
        AG->>BE: update_history result=failed / rolled_back
    end
```

Rules

* **Keys**: offline root key signs a short-lived online signing key list (TUF-style delegation). Agents pin the root public key at install; key rotation and revocation are delivered as signed metadata.
* **Never execute unverified bytes**: verification happens before decompression or parsing.
* **Anti-rollback**: monotonic `version` per (component, channel) enforced by DB unique constraint and by the agent; an explicitly signed "rollback" package has a *higher* version number containing older content.
* **Freeze attack protection**: manifests carry an expiry; agents alert when they cannot get fresh metadata.
* **App binaries**: Windows MSI/MSIX are Authenticode-signed (EV/Trusted Signing), and the agent checks both signature and manifest hash. Android app updates go through Google Play (or the enterprise managed store); CYBERFORT never side-loads its own APK updates.
* **OS/third-party patches** (from the CVE workflow) are installed only through vendor mechanisms (Windows Update/WUA API, winget with source pinning and hash check, Google Play) and only after policy approval; never from URLs in CVE text.
