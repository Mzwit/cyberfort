# 8. Development roadmap and milestones

Durations assume a core team of ~6 engineers (backend ×2, Windows ×2 incl. driver, Android ×1, ML/intel ×1) plus part-time QA/design. Each milestone has an exit gate; nothing moves forward on a red gate.

| # | Phase | Duration | Milestone / exit gate | Status |
|---|---|---|---|---|
| M1 | Requirements and architecture | 2 wk | These 10 documents reviewed; threat model of CYBERFORT itself (STRIDE) | **Done (this delivery)**, threat model to be expanded |
| M2 | Backend foundation | 3 wk | Auth, RBAC, enrolment, security APIs, audit, migrations; CI green; container builds | **Done (this delivery)** |
| M3 | Windows engine (Phase 3) | 10–12 wk | On-demand + scheduled scan detects EICAR and the signed test corpus; 0 FPs on 100k clean-file set; quarantine/restore round trip; minifilter passes Driver Verifier + HLK; fail-open proven by killing the service under I/O load | Not started |
| M4 | Android engine (Phase 4) | 8 wk | App assessment + SAF APK scan; VpnService DNS filter blocks test phishing domains; battery budget < 1 %/day in Battery Historian; Play pre-launch report clean | Not started |
| M5 | CVE intelligence (Phase 5) | 6–8 wk | Incremental NVD/KEV/EPSS/MSRC/ASB sync with rate-limit handling; matcher precision ≥ 95 % on a hand-labelled inventory set; signed update publisher + agent verifier with rollback tests | Not started |
| M6 | AI intelligence (Phase 6) | 8–10 wk | Models trained on licensed datasets (e.g. EMBER/SOREL-20M features for PE, AndroZoo-derived with licence for APK); held-out test FPR ≤ 0.1 % at chosen threshold; explanations per detection; approval workflow | Not started |
| M7 | User interfaces (Phase 7) | 8 wk | WinUI dashboard, Android UI, admin portal showing only real backend data; accessibility (WCAG 2.2 AA) | Not started |
| M8 | Security hardening (Phase 8) | 6 wk | External pentest; update-integrity attack tests; privilege boundary tests; load test 10k simulated devices | Not started |
| M9 | Production packaging (Phase 9) | 4 wk | Signed MSI + driver (attestation/WHQL), AAB on Play internal track, Helm chart, docs, release notes | Not started |

Critical path: M3 driver signing (Microsoft Partner Center/EV cert, HLK) and AV-specific programmes (Microsoft Virus Initiative membership for ELAM/PPL and Security Center registration; Play `QUERY_ALL_PACKAGES` declaration) take weeks of external lead time — **start applications during M3, not M9.**

Next thread (Phase 3) will need: a Windows 10/11 build machine or VM with Visual Studio 2022, WDK, and test-signing enabled VM for driver work; Rust toolchain; a Microsoft Partner Center account for eventual driver signing.
