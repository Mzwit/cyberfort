# 10. Risk assessment: technical feasibility and OS restrictions

Likelihood/Impact: H/M/L. "Response" is the safest practical alternative where the brief's ask is not possible with supported APIs.

## 10.1 Windows

| # | Risk / restriction | L | I | Response |
|---|---|---|---|---|
| W1 | Kernel drivers must be Microsoft-signed (attestation for Win10/11 client; WHQL/HLK for broader compatibility). Unsigned drivers only load with test signing. | H | H | Budget for EV/Trusted Signing + Partner Center early. Develop on test-signed VMs. Ship user-mode-only protection (ETW + on-access scan via directory change notifications) until the signed minifilter is approved. |
| W2 | Early-launch anti-malware (ELAM), Protected Process Light for the service, and registration as an AV in Windows Security Center require **Microsoft Virus Initiative (MVI)** membership, which requires independent test results. | H | H | Run alongside Defender (never disable it). Apply to MVI once AV-TEST/AV-Comparatives participation is feasible. Self-protection until then uses ACLs, service recovery and tamper detection, which an admin-level attacker can defeat — documented honestly. |
| W3 | A buggy minifilter can blue-screen or deadlock machines. | M | H | Minimal kernel code, no parsing in kernel, timeouts + fail-open, Driver Verifier, HLK, staged rollout, safe-mode kill switch. |
| W4 | Defender interoperability: two real-time scanners can double CPU cost and contend over files. | M | M | Exclusion coordination is limited without WSC registration; use performance profiles, scan caches and measure with WPR/WPA. |
| W5 | Ransomware rollback: VSS can be deleted by admin-level malware; encrypted files are not recoverable without a clean copy. | H | H | Protected backup of user-designated folders to a store the service controls; detect and block `vssadmin delete`/WMI shadow deletion where possible; UI never promises recovery without a backup. |
| W6 | Microsoft-Windows-Threat-Intelligence ETW provider requires PPL anti-malware signer. | H | M | Use standard kernel-process/file/registry ETW + AMSI until MVI. |
| W7 | Windows 10 support: ended 2025-10-14; ESU available to 2027-10-12. Windows 11 24H2 Home/Pro servicing ended 2026-10-13. | — | M | Support only in-service builds; agent reports out-of-support OS as a top risk. |
| W8 | Automatic patching of third-party apps: vendors differ; some have no silent, signed installer. | H | M | Only vendor mechanisms (WUA, winget with hash pinning, vendor MSI with Authenticode signer check); otherwise give instructions, not automation. |

## 10.2 Android

| # | Risk / restriction | L | I | Response |
|---|---|---|---|---|
| A1 | App sandbox: no access to other apps' private data or memory; no file-system-wide scanning since scoped storage (Android 11+). | — | H | Scan package metadata, APKs via `PackageManager` source paths where readable, and user-selected files via SAF. UI states the limits. |
| A2 | `QUERY_ALL_PACKAGES` needs a Play policy declaration (antivirus is an accepted use case). | M | H | File the declaration; fall back to `<queries>` + user flow if rejected. |
| A3 | No real-time interception of installs; only `PACKAGE_ADDED` broadcasts after install (restricted for manifest receivers). | H | M | Scan on next app launch/WorkManager run and via Play Integrity; managed mode can block sideloading via policy. |
| A4 | `VpnService`: only one VPN active; conflicts with the user's VPN; no TLS content visibility; Private DNS bypasses our DNS filter. | H | M | DNS-level filtering only; detect conflicts and tell the user; never install user CA certificates for interception. |
| A5 | Background limits (Doze, App Standby buckets, OEM killers) delay scans. | H | M | WorkManager with constraints; Battery Saver profile; don't promise exact schedules. |
| A6 | Root detection is unreliable against determined attackers. | H | M | Use Play Integrity (MEETS_STRONG_INTEGRITY) as the primary signal; local checks are advisory. |
| A7 | Google Play requires targetSdk 36 for new apps and updates (from 2026-08-31). | — | M | Target 36 from day one. |
| A8 | Accessibility-service-based "protection" is restricted by Play policy and abused by malware. | — | H | Not used. |

## 10.3 Backend / intelligence / ML

| # | Risk | L | I | Response |
|---|---|---|---|---|
| B1 | NVD processing backlogs mean many recent CVEs lack CPE configurations. | H | H | Supplement with vendor sources (MSRC, ASB, OSV); unmatched CVEs stay unassessed instead of being guessed. |
| B2 | NVD rate limits (5/30 s public). | H | L | API key, incremental sync, backoff, caching. |
| B3 | CPE/vendor naming mismatches cause false negatives/positives. | H | M | Normalisation tables, CPE dictionary, `needs_review` status, analyst feedback loop. |
| B4 | Malware datasets carry legal/licensing constraints; live samples are dangerous. | M | H | Use licensed feature datasets; live samples only in the isolated lab/sandbox. |
| B5 | ML false positives on legitimate software damage trust. | H | H | High thresholds, ML-only detections default to "suspicious" (not auto-quarantine), allow-listing of signed publishers, human approval of model releases. |
| B6 | Compromise of the update signing key = mass compromise. | L | Critical | Offline root key in HSM, short-lived online keys, two-person release, transparency log. |
| B7 | Audit-chain integrity is tamper-*evident*, not tamper-*proof*, against a DB superuser who rewrites the whole chain. | M | M | Periodically anchor the latest `entry_hash` to an external write-once store (Phase 8). |
| B8 | HS256 JWT means the API holds the signing secret. | M | M | Move to EdDSA + JWKS with KMS-held keys in Phase 8; rotation already supported by key id. |

## 10.4 Not achievable as literally specified

* **"Detect every zero-day"** — no product can. CYBERFORT layers signatures, heuristics, behaviour and ML and reports confidence.
* **"Inspect every app on Android"** — not possible without root/device-owner; documented above.
* **"Recover encrypted files"** — only from protected backups/versions that exist.
* **Kernel-level protection before MVI/driver signing** — not possible on retail Windows without test-signing; user-mode alternatives are used meanwhile.
