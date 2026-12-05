# 5. Windows and Android component diagrams

## 5.1 Windows agent

```mermaid
flowchart TB
    subgraph Kernel["Kernel mode (minimal)"]
        MF["cyberfort.sys<br/>Filter Manager minifilter<br/>IRP_MJ_CREATE / CLEANUP / SET_INFORMATION"]
        WFPK["WFP callout (optional, later)<br/>only if user-mode filters are insufficient"]
    end
    subgraph Service["CyberfortSvc (.NET 10, LocalSystem, PPL when eligible)"]
        PORT["Filter port client<br/>bounded queue, 5 s timeout"]
        RT["Real-time scan queue<br/>dedupe by FileId+USN"]
        ENG["scan-core (Rust via C ABI)<br/>hash cache, sigdb, YARA-X, PE heuristics"]
        ML["GBDT evaluator in scan-core<br/>signed ml_model package"]
        BEH["Behaviour monitor<br/>ETW process/file/registry, AMSI provider"]
        RAN["Ransomware guard<br/>entropy + rename-rate, canaries, VSS tamper"]
        NET["Network monitor<br/>WFP user-mode filters, DNS ETW"]
        Q["Quarantine vault<br/>AES-GCM, ACL SYSTEM-only"]
        INV["Inventory + patch state<br/>Uninstall keys, MSI, AppX, WUA API"]
        UPD["Update client<br/>Ed25519 verify, anti-rollback, A/B slots"]
        SYNC["Backend sync<br/>offline queue in SQLite"]
        DB[(SQLite<br/>local events, cache)]
    end
    subgraph User["User mode, unprivileged"]
        UI["WinUI 3 dashboard"]
        TRAY["Tray + toast notifications"]
    end
    WSC["Windows Security Center"]
    DEF["Microsoft Defender<br/>(left enabled)"]

    MF -- "FltSendMessage<br/>(timeout → allow)" --> PORT --> RT --> ENG
    ENG --> ML
    BEH --> ENG
    RAN --> Q
    ENG --> Q
    NET --> WFPK
    SYNC <--> DB
    UPD --> ENG
    UI <-- "named pipe, ACL: interactive users read, admins act" --> Service
    Service -. "registers as AV only after MVI/WSC onboarding" .-> WSC
    WSC -.-> DEF
```

Driver rules: no parsing in kernel; all scanning in the service. Every `FltSendMessage` has a timeout and the driver **fails open** (allows I/O) if the service is absent or slow, logging a tamper/health event, so a crashed service cannot hang the machine. Driver install/uninstall goes through the signed INF; a boot-safe-mode switch disables the filter. The driver ships only with Microsoft attestation/WHQL signing.

## 5.2 Android app

```mermaid
flowchart TB
    subgraph App["CYBERFORT Android (Kotlin, Compose, minSdk 29, targetSdk 36)"]
        UI2["Compose UI"]
        VM["ViewModels"]
        APPS["App assessment<br/>PackageManager: signer, installer,<br/>permissions, targetSdk, hash"]
        APK["APK analyser<br/>SAF-selected files only"]
        ENG2["scan-core (Rust via JNI)<br/>hash + YARA-X + DEX heuristics"]
        VPN["Web protection<br/>VpnService local DNS filter<br/>no TLS interception"]
        DEV["Device assessment<br/>Play Integrity, patch level,<br/>screen lock, dev options, Wi-Fi"]
        WM["WorkManager<br/>scheduled scans, intel sync<br/>battery/network constraints"]
        UPD2["Content updater<br/>Ed25519 verify, anti-rollback"]
        ROOM[(Room DB)]
        KS["Android Keystore<br/>wraps device secret"]
        NOTI["Notifications"]
    end
    subgraph Optional["Managed mode (Android Enterprise)"]
        DPC["Device/profile owner policies<br/>via Android Management API"]
    end
    BE["CYBERFORT backend"]
    PP["Google Play Protect"]

    UI2 --> VM --> APPS & APK & DEV
    APPS --> ENG2
    APK --> ENG2
    WM --> UPD2 --> ENG2
    WM --> BE
    VPN --> ROOM
    VM --> ROOM
    BE <-- "HTTPS, device JWT,<br/>certificate pinning on public key" --> WM
    KS --> WM
    DPC -.-> APPS
    PP -.- APPS
```

What Android allows, and therefore what the app does: it sees installed package metadata (with `QUERY_ALL_PACKAGES` justified under Play's antivirus exception, or `<queries>` otherwise), APK files on shared storage the user selects, and DNS for traffic it routes through its own VPN. It **cannot** read other apps' private data, scan `/data/app` contents directly, or intercept TLS, and the UI says so.
