# 8. Development roadmap and milestones

Durations assume a core team of ~6 engineers (backend ×2, Windows ×2 incl. driver, Android ×1, ML/intel ×1) plus part-time QA/design. Each milestone has an exit gate; nothing moves forward on a red gate.

| # | Phase | Duration | Milestone / exit gate | Status (Dec 2026) |
|---|---|---|---|---|
| M1 | Requirements and architecture | 2 wk | These 10 documents reviewed; threat model of CYBERFORT itself (STRIDE) | **Done (this delivery)**, threat model to be expanded |
| M2 | Backend foundation | 3 wk | Auth, RBAC, enrolment, security APIs, audit, migrations; CI green; container builds | **Done (this delivery)** |
| M3 | Windows engine (Phase 3) | 10–12 wk | On-demand + scheduled scan detects EICAR and the signed test corpus; 0 FPs on 100k clean-file set; quarantine/restore round trip; minifilter passes Driver Verifier + HLK; fail-open proven by killing the service under I/O load | Engine, agent, quarantine and EICAR/test-corpus detection done and tested in Windows CI; minifilter source only (not compiled, signed or HLK-tested); 100k clean-file FP run not done |
| M4 | Android engine (Phase 4) | 8 wk | App assessment + SAF APK scan; VpnService DNS filter blocks test phishing domains; battery budget < 1 %/day in Battery Historian; Play pre-launch report clean | Shared core done and tested; app builds and passes lint; not yet run on a device or measured for battery |
| M5 | CVE intelligence (Phase 5) | 6–8 wk | Incremental NVD/KEV/EPSS/MSRC/ASB sync with rate-limit handling; matcher precision ≥ 95 % on a hand-labelled inventory set; signed update publisher + agent verifier with rollback tests | Feeds, matcher, risk scoring and signed-content publishing done and tested; hand-labelled precision set not built |
| M6 | AI intelligence (Phase 6) | 8–10 wk | Models trained on licensed datasets (e.g. EMBER/SOREL-20M features for PE, AndroZoo-derived with licence for APK); held-out test FPR ≤ 0.1 % at chosen threshold; explanations per detection; approval workflow | Pipeline and engine evaluator done; no model trained (needs a commercially licensed dataset) |
| M7 | User interfaces (Phase 7) | 8 wk | WinUI dashboard, Android UI, admin portal showing only real backend data; accessibility (WCAG 2.2 AA) | Admin portal done; Windows tray app done (WinForms, not WinUI); Android UI done; WCAG audit not done |
| M8 | Security hardening (Phase 8) | 6 wk | External pentest; update-integrity attack tests; privilege boundary tests; load test 10k simulated devices | Hardening items in 11-hardening.md done; external pentest and load test not done |
| M9 | Production packaging (Phase 9) | 4 wk | Signed MSI + driver (attestation/WHQL), AAB on Play internal track, Helm chart, docs, release notes | MSI and CyberfortSetup.exe built and install-tested in CI; signing needs your certificate; driver not shipped |

Critical path: M3 driver signing (Microsoft Partner Center/EV cert, HLK) and AV-specific programmes (Microsoft Virus Initiative membership for ELAM/PPL and Security Center registration; Play `QUERY_ALL_PACKAGES` declaration) take weeks of external lead time — **start applications during M3, not M9.**

Still needed for the driver: a Windows 10/11 build machine or VM with Visual Studio 2022, WDK, and test-signing enabled VM for driver work; Rust toolchain; a Microsoft Partner Center account for eventual driver signing.
