# 12. Consumer protection modules (Bitdefender-style suite)

The person asked for CYBERFORT to install and work like a full consumer suite. Each module is our own
design and is listed here with what it really does and its limits. Order agreed on 2026-12-10.

| # | Module | Status | How it works | Limits |
|---|--------|--------|--------------|--------|
| 1 | Installer | Done | WiX bundle with own theme (`agents/windows/setup/theme.xml`), Start menu and desktop shortcuts, "Open CYBERFORT" at the end, "CYBERFORT Antivirus" in Installed apps | Shows "Unknown publisher" until an Authenticode certificate is supplied. Not registered with Windows Security Center (needs Microsoft MVI membership), so Defender stays on alongside. |
| 2 | Vulnerability scan | Done | Service uploads the installed-program list; the server matches it and the Windows build against NVD, CISA KEV and Microsoft data on upload; `GET /agent/vulnerabilities`; app page "Vulnerabilities" | Programs identified by name only are shown as "Check", not confirmed. No automatic updating of third-party apps. |
| 3 | Web protection | In progress | Daily signed `reputation` package (Phishing.Database active phishing domains, MIT); engine re-validates every name; the service writes them as `0.0.0.0` lines inside a marked section of the hosts file; removed when switched off, when the licence ends, and on uninstall | Blocks whole host names, not single pages; no block page (the site just fails to load); browsers using their own DNS-over-HTTPS bypass it. URLhaus is used only if `URLHAUS_COMMERCIAL_OK=1` (abuse.ch terms need a Spamhaus subscription for commercial use). |
| 4–10 | Ransomware folders, firewall/Wi-Fi, webcam/mic, behaviour monitoring, optimizer/profiles/rescue, anti-tracker/safe banking, Android extras | Planned | | |
| — | VPN, password manager | Deferred by the person until 1–10 are done | | VPN needs paid servers. |
