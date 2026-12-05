# CYBERFORT Windows agent (Phase 3)

| Part | Path | Status |
|---|---|---|
| Native scan engine | `../../engines/scan-core` | Implemented, 28 Rust tests |
| Agent core library (.NET 10) | `src/Cyberfort.Agent.Core` | Implemented: P/Invoke engine + encrypted quarantine, scan orchestration and auto-quarantine policy, SQLite offline outbox with backoff, backend client (enrol, device token, heartbeat, policy, uploads), cron scheduling, user-mode file monitor, filter-port client, Uninstall-registry inventory, Defender status via WMI, DPAPI secret storage |
| Windows service host | `src/Cyberfort.Agent.Service` (`CyberfortAgent.exe`, service name `CyberfortSvc`) | Implemented: sync, scheduled-scan and real-time workers; CLI `enroll`, `scan`, `quarantine list/restore` |
| Minifilter driver | `driver/` | **Source only: not compiled, not tested, not signed** (see `driver/README.md`) |
| WinUI dashboard | — | Phase 7 |
| MSI installer | — | Phase 9 |

## Tests

```bash
cd ../../engines/scan-core && cargo build --release      # builds the native library the tests load
cd - && dotnet test Cyberfort.Agent.slnx                   # 13 tests
```

What the tests cover: EICAR detection through the native engine; refusal of untrusted, tampered and wrong-component packages; auto-quarantine and restore; policy-disabled quarantine; outbox backoff and persistence across restarts; cron due-logic; file-monitor settle-and-scan; minifilter message layout; quiet real-time checks.

**End-to-end against a live backend** (run here): enrol → device token → heartbeat → scan → EICAR auto-quarantined → scan report, security event and inventory delivered; the backend then lists the threat as `quarantined` (signature, confidence 1.0). Run it yourself with `CYBERFORT_E2E_API=http://127.0.0.1:8000/ CYBERFORT_E2E_ENROLL_TOKEN=<token> dotnet test --filter EndToEnd`.

## What has NOT been verified yet

All tests ran on Linux. The Windows-only pieces compile but have **not been executed on Windows**: DPAPI storage, registry inventory, Defender WMI query, the Windows service host, removable-drive detection, the filter-port client against the real driver, and the driver itself. Phase 3 is complete only after a run on a Windows 10/11 test VM:

1. `cargo build --release` in `engines/scan-core` (MSVC toolchain) → `cyberfort_scan_core.dll`.
2. `dotnet publish src/Cyberfort.Agent.Service -c Release -r win-x64` and copy the DLL beside `CyberfortAgent.exe`.
3. Put signed `signatures.pkg` and `yara.pkg` in `%ProgramData%\CYBERFORT\content\`; set `Agent:TrustedKeys` and `Agent:BackendUrl` in `appsettings.json`.
4. `CyberfortAgent.exe enroll --token <token>`, then `sc create CyberfortSvc binPath= "<path>\CyberfortAgent.exe" start= auto obj= LocalSystem` and `sc start CyberfortSvc`.
5. Verify: EICAR dropped in Downloads is quarantined within seconds; quick scan runs at the scheduled time; the device appears in the backend with Defender status.

## Platform limitations

* Without the signed minifilter, on-access protection is **post-write** (FileSystemWatcher): it detects and quarantines but cannot stop a file from being opened. Watcher buffer overflows are logged and need a follow-up scan.
* Microsoft Defender is never disabled. Registering CYBERFORT as the system AV in Windows Security Center, ELAM and protected-process status require Microsoft Virus Initiative membership.
* The ransomware detector (in scan-core) needs per-process write telemetry, which comes from the minifilter's modified-file notifications; it is not active in the watcher fallback.
