# CYBERFORT for Android (Phase 4)

Kotlin, minSdk 29, targetSdk 36. Two Gradle modules:

| Module | What it is | Status |
|---|---|---|
| `:core` | Pure Kotlin/JVM security logic shared by the app | **Built and tested** (`./gradlew :core:test`, 31 tests incl. live backend E2E and a real signed APK) |
| `:app`  | Android app: Jetpack Compose UI, Room outbox, WorkManager, VpnService DNS filter, Keystore | **Written, not yet compiled.** The development container cannot reach Google's Maven/SDK hosts; CI (`android-ci.yml`) builds and lints it with the Android SDK. |

`settings.gradle.kts` includes `:app` only when an Android SDK is found (`ANDROID_HOME`, `ANDROID_SDK_ROOT` or `sdk.dir` in `local.properties`).

## What `:core` does (and how it was verified)

- **Signed content** (`signed/SignedPackage`): Ed25519 envelopes, byte-compatible with `engines/scan-core`. Anti-rollback, expiry (blocks install only), key revocation, payload parsed only after the signature verifies. Verified against the packages produced by the Rust `cfscan sign` tool.
- **Signature sets** (`signatures/SignatureSet`): exact SHA-256 matches. This is the only path to a `malicious` verdict for files, together with known-bad signer certificates from a signed reputation feed.
- **APK static analysis** (`apk/`): bounds-checked binary AndroidManifest parser, components and implicit export rules (pre-API 31), v1 and v2/v3/v3.1 signer certificate extraction, and decompression-bomb limits. Fuzzed with 3,000 mutated manifests; the fuzzing found and fixed an integer-overflow allocation bug. A real Gradle-built APK was parsed and its v2 signer digest matched an independent OpenSSL extraction. **v2/v3 signatures are extracted, not re-verified**; Android verifies them at install, and the UI says so.
- **App risk analysis** (`permissions/AppRiskAnalyzer`): explainable findings such as accessibility abuse, SMS/OTP access, notification listeners, overlays, droppers, device admin, call control, stalkerware capability sets, legacy targetSdk, debuggable builds and untrusted installers. Capability combinations give at most `suspicious` (confidence 0.6). System apps are capped at low risk. *Known false-positive class:* legitimate tools that genuinely need these capabilities. For example, the Appium Settings test helper is flagged `suspicious` because it reads SMS and notifications through an accessibility service. The user sees each reason and decides.
- **Link checking** (`url/UrlAnalyzer`): signed domain blocklist (`malicious`), plus heuristics (`suspicious`): `@` obfuscation, raw IPs, homographs (mixed scripts), look-alike brand domains, brand-in-subdomain, cleartext login pages, shorteners. A clean result is worded "no warning signs", never "safe". The registrable domain uses a compact suffix list, not the full Public Suffix List.
- **Wi-Fi assessment** (`wifi/WifiAssessor`): open/WEP/WPA/TKIP/WPS, evil-twin indicator (same SSID advertised with weaker security), captive portal, unencrypted DNS on open networks.
- **Device posture** (`device/DevicePosture`, `BulletinMatcher`): patch age, unsupported OS level, screen lock, ADB, and root indicators. Local root checks yield `warning`; only a server-decoded Play Integrity verdict can yield `compromised`. Bulletin matching requires both an older patch level *and* an affected Android version. Vendor-chipset CVEs are "possibly affected" unless the chipset vendor is known.
- **DNS filter packets** (`dns/DnsFilter`): IPv4/IPv6 UDP and DNS query parsing, NXDOMAIN synthesis, reply packets with verified IP/UDP checksums, and parent-domain blocklist matching with an allow-list.
- **Backend client** (`backend/`): OkHttp, HTTPS-only (except emulator/loopback), device-token refresh on 401, and permanent vs retryable error classes. A live E2E run enrolled an Android device, sent a heartbeat, uploaded an event and an APK scan, and the backend recorded the threat with platform `android`.

Run the E2E test: `CYBERFORT_E2E_API=http://127.0.0.1:8000 CYBERFORT_E2E_ENROLL_TOKEN=cfe_… ./gradlew :core:test`.

## Android platform limits (by design of Android, not gaps to hide)

- **No real-time file scanning.** Apps cannot intercept file opens. CYBERFORT scans installed apps periodically and on demand, and scans APKs the user opens or shares to it.
- **Cannot remove other apps.** It can only recommend removal and open the system App info screen.
- **QUERY_ALL_PACKAGES** is required to see installed apps; Google Play allows it for security apps after a policy declaration.
- **DNS filter** uses `VpnService` (no foreground service; the system keeps a bound VPN running, and "Always-on VPN" makes it persistent). Only one VPN can be active. Apps with their own DNS-over-HTTPS, or Android Private DNS set to a hostname, bypass it. TLS is never intercepted.
- **Wi-Fi details** require location permission (an Android rule).
- **Play Protect status** is not readable on-device; the Play Integrity verdict must be requested with a cloud project and decoded server-side (backend endpoint planned in Phase 8).
- **Content keys:** release builds must set `-Pcyberfort.contentKeys=keyId:hex`. Without it the app refuses all signature and reputation packages, and says so in Settings.
