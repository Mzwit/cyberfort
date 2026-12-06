# Deployment and packaging (Phase 9)

What a release contains, how to install each part, and what is still the operator's job.

## Release process

1. Tag `vX.Y.Z` on `main`. `.github/workflows/release.yml` then:
   - builds and tests the Windows agent, builds the **MSI**, installs it on a fresh Windows runner, scans
     EICAR with the installed agent, starts the service and uninstalls it (`agents/windows/installer/smoke-test.ps1`);
   - builds the Android **release APK and AAB** (R8 + resource shrinking);
   - builds the `api` and `portal` container images and pushes them to `ghcr.io/<owner>/cyberfort-{api,portal}:X.Y.Z`;
   - writes CycloneDX **SBOMs** for both images and the source tree, and a `SHA256SUMS` file;
   - creates a **draft** GitHub release with all of the above. A person reviews and publishes it.
2. `workflow_dispatch` on the same workflow is a dry run: everything is built, nothing is pushed or released.

## Signing (required before distribution)

| Artifact | How it is signed | If not configured |
|---|---|---|
| Windows MSI | Authenticode via `signtool`, secrets `WINDOWS_CODESIGN_PFX_B64` + `WINDOWS_CODESIGN_PASSWORD` | Built **unsigned**. SmartScreen will warn; do not distribute. |
| Android APK/AAB | Gradle signing from secrets `ANDROID_KEYSTORE_B64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`; verified with `apksigner` | Built **unsigned** (the build log says so). Not installable. |
| Detection content (signatures, YARA, ML model) | Ed25519, offline (`cfscan sign` / HSM). Agents refuse anything else. | Agents run with that detection layer inactive and report it. |
| Container images | Not signed yet (cosign is a follow-up). Pin by digest from the release notes. | n/a |

No signing keys are stored in the repository.

## Server (backend + portal)

`deploy/docker-compose.yml` runs Postgres, Redis, migrations, the API, the intel scheduler and the portal on
one host. For production:

- Put TLS termination in front of the portal (it proxies `/api` to the backend on the same origin).
- Use managed Postgres with backups; set `POSTGRES_PASSWORD`, `CYBERFORT_JWT_SECRET` (32+ random chars),
  `CYBERFORT_ENVIRONMENT=production`, and optionally `CYBERFORT_NVD_API_KEY`.
- Optional hardening: `CYBERFORT_DEVICE_BINDING_REQUIRED=true` once all agents are on a key-binding build;
  `CYBERFORT_PLAY_INTEGRITY_*` once a Google Cloud project is linked (see `docs/architecture/11-hardening.md`).
- Create the first owner: `docker compose run --rm api python -m app.cli create-owner --org "Acme" --email you@acme.example`
  (prompts for the password). Self-service `POST /api/v1/auth/register` is **disabled in production** unless
  `CYBERFORT_ALLOW_SELF_REGISTRATION=true`, so a reachable server cannot be used to create new organisations.

## Windows agent (MSI)

```
msiexec /i cyberfort-agent-X.Y.Z-x64.msi /qn
```

- Installs to `C:\Program Files\CYBERFORT\Agent` (self-contained .NET + `cyberfort_scan_core.dll`).
- Registers the service `CyberfortSvc` (LocalSystem, automatic, restarts on failure) but **does not start it**:
  the agent refuses to run without content-signing keys.
- Creates `C:\ProgramData\CYBERFORT` (database, quarantine, content) with access for SYSTEM and Administrators only.

Then, elevated:

1. Edit `C:\Program Files\CYBERFORT\Agent\appsettings.json`: `Agent:BackendUrl` (https) and `Agent:TrustedKeys`
   (your content-signing public key). The file is kept on upgrade.
2. Put signed packages in `C:\ProgramData\CYBERFORT\content\` (`signatures.pkg`, `yara.pkg`, optional `ml_model.pkg`).
3. `"C:\Program Files\CYBERFORT\Agent\CyberfortAgent.exe" enroll --token <token from the portal>`
4. `Start-Service CyberfortSvc`

Mass deployment: push the MSI with Intune/ConfigMgr/GPO and the configured `appsettings.json` as a file
deployment, then run step 3 with a multi-use enrolment token.

Uninstall: `msiexec /x <msi> /qn`. The data folder (quarantine, logs) is intentionally left in place.

**Not packaged:** the kernel minifilter (source only, unsigned; would need an EV certificate and Microsoft
attestation signing). Real-time protection uses the user-mode file monitor.

## Android app

- Distribute the signed AAB through Google Play (managed Play for organisations) or the signed APK through
  your MDM. Set `cyberfort.contentKeys` and optionally `cyberfort.backendUrl` as Gradle properties in the
  release pipeline; without content keys the app refuses every detection package.
- The app has **not yet run on a physical device**; do a device test pass before rollout.

## What has been verified

| Item | Where |
|---|---|
| MSI install, file layout, data-folder ACL, EICAR detection by the installed agent, service start, clean uninstall | `windows-agent-ci` on `windows-latest` |
| Android release build with R8 | `android-ci` `release` job |
| Container image build + portal smoke test (CSP, SPA routing) | `portal-ci` `image` job, `release` `images` job |
| SBOMs and checksums | `release` `publish` job (artifact `cyberfort-release`) |
