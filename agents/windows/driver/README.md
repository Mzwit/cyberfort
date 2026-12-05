# CYBERFORT minifilter driver (Phase 3c)

**Status: source written, NOT compiled, NOT tested, NOT signed.** It cannot be built in the Linux environment where it was written. Treat it as a reviewed starting point until it passes the steps below.

## What it does

| Callback | Behaviour |
|---|---|
| `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` (image map, `PAGE_EXECUTE`) | Sends `CfMsgScanBeforeExecute` to CyberfortSvc and waits **at most 3 s**. Blocks (`STATUS_ACCESS_DENIED`) only on an explicit "deny" reply. |
| `IRP_MJ_WRITE` | Marks the handle as modified (stream-handle context). |
| `IRP_MJ_CLEANUP` | For modified handles, sends `CfMsgFileModified` (async, 100 ms send timeout) so the service scans the file and feeds the ransomware detector. |

Fail-open everywhere: no connected service, timeout, allocation failure or name-query failure ⇒ the I/O proceeds. The service's own process is excluded to prevent recursion. Port DACL = SYSTEM + Administrators; one client connection.

The user-mode side is `Cyberfort.Agent.Core/Monitoring/FilterPortClient.cs` (compiled and unit-tested for message layout; not run against the driver).

## Build and test (on Windows)

1. Visual Studio 2022 + WDK matching your target Windows build. Create a "Filter Driver: Filter Manager" project, add `CyberfortFilter.c`, `CyberfortShared.h`, `CyberfortFilter.inf`; link `fltMgr.lib`.
2. Test VM only: `bcdedit /set testsigning on`, reboot; sign with a test certificate.
3. Install: right-click the INF → Install (or `RUNDLL32 SETUPAPI.DLL,InstallHinfSection DefaultInstall 132 CyberfortFilter.inf`), then `fltmc load CyberfortFilter`; verify with `fltmc filters`.
4. Enable Driver Verifier (`verifier /standard /driver CyberfortFilter.sys`) and run: the service's scan loop, the EICAR-execution test, a 10k-file copy benchmark, and **kill the service under load** (I/O must continue: fail-open).
5. Run the HLK filter-driver tests. Unload with `fltmc unload CyberfortFilter`; uninstall via the INF `DefaultUninstall` section.
6. Before release: request a production altitude from Microsoft, sign via Partner Center (attestation for Windows 10/11 client; WHQL for wider coverage).

Recovery: the driver is demand-start, so a faulty build is not loaded at boot. If needed, boot to Safe Mode and `sc delete CyberfortFilter`.
