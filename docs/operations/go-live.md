# Going live: website, free trial, licences and daily updates

This puts the consumer edition online on free hosting: a public website at `https://<your-app>.onrender.com`
with a **Download free trial** button (`CyberfortSetup-<version>.exe`), licence keys you sell, and daily
protection updates. Everything below is free except an optional code-signing certificate.

| Piece | Where it runs | Cost |
|---|---|---|
| Website, API, admin console (`/console/`) | Render free web service (sleeps when idle; first visit takes ~1 minute) | Free |
| Database | Neon free Postgres | Free |
| Installer downloads | GitHub release assets of this repository, served through `/download/windows` | Free |
| CVE sync (every 6 h) and signed content (daily) | GitHub Actions (`intel-sync`, `content-daily`) | Free minutes |
| Licence emails | Any SMTP relay, e.g. Brevo (300 emails/day free) | Free |

## 1. Database (Neon)
1. Sign up at neon.tech and create a project (region close to your users).
2. Copy the **connection string** (`postgresql://...?sslmode=require`). You need it in steps 3 and 4.

## 2. Content-signing key (signs every update the agents install)
On any computer with Rust, from `engines/scan-core`:
```
cargo run --release --bin cfscan -- keygen --out content.key
```
It prints the **public key** (hex). Keep `content.key` secret and backed up: losing it means agents
can no longer receive updates until they are reinstalled with a new key.

## 3. GitHub settings for this repository
*Settings → Secrets and variables → Actions*

Secrets:
- `CYBERFORT_DATABASE_URL`: the Neon connection string
- `CYBERFORT_CONTENT_SIGNING_KEY`: the contents of `content.key`
- `MALWAREBAZAAR_AUTH_KEY` (optional): adds MalwareBazaar hash signatures. Read the abuse.ch terms first:
  commercial use of MalwareBazaar may need a paid Spamhaus subscription.

Variables:
- `CYBERFORT_PUBLIC_URL`: `https://<your-app>.onrender.com` (known after step 4; update it then)
- `CYBERFORT_CONTENT_PUBLIC_KEYS`: `{"cf-content-1": "<public key from step 2>"}`

Then create a **fine-grained personal access token** (GitHub → Settings → Developer settings) limited to this
repository with *Contents: Read-only*. The website uses it to hand out installer and update downloads
while the repository stays private.

## 4. Render
1. Sign up at render.com, **New → Blueprint**, pick this repository. It reads `render.yaml`.
2. Fill in the values it asks for:
   - `CYBERFORT_DATABASE_URL`: Neon connection string
   - `CYBERFORT_PUBLIC_URL`: the service URL (e.g. `https://cyberfort.onrender.com`)
   - `CYBERFORT_SELLER_NAME`: your legal or trading name (shown in the terms and refund policy)
   - `CYBERFORT_SUPPORT_EMAIL`: where buyers write to you (the Buy button opens an email to it)
   - `CYBERFORT_DOWNLOAD_TOKEN`: the GitHub token from step 3
   - `CYBERFORT_CONTENT_PUBLIC_KEYS`: same JSON as the GitHub variable
   - `CYBERFORT_SMTP_*`: your SMTP relay (Brevo: host `smtp-relay.brevo.com`, port 587, your Brevo login and SMTP key; `CYBERFORT_SMTP_FROM` like `CYBERFORT <licences@yourdomain.com>`)
   - `CYBERFORT_BOOTSTRAP_EMAIL` / `CYBERFORT_BOOTSTRAP_PASSWORD`: your admin login (delete both after first sign-in)
   - Leave the `CYBERFORT_PADDLE_*` values empty while you sell manually.
3. Deploy. Check `https://<your-app>.onrender.com/` (website) and `/console/` (admin sign-in).

## 5. First release
1. Run the **content-daily** workflow once by hand (*Actions → content-daily → Run workflow*) so the first
   signed rules exist. After that it runs every day by itself. Run **intel-sync** once too.
2. Tag a version: `git tag v1.0.0 && git push origin v1.0.0`. The **release** workflow builds and tests
   `CyberfortSetup-1.0.0.exe` and creates a **draft** release.
3. Open the draft release on GitHub, check it, and press **Publish**. The website's Download button
   now serves it. Every later published release replaces it automatically.

## Selling licences (manual)
When someone pays you:
1. Sign in at `/console/`, open **Licences**.
2. Enter their email, seats (computers) and validity (default 365 days), tick **Email the key**, press **Create**.
3. They paste the key in the CYBERFORT window (**Enter licence key**). The licence moves with them if they
   reinstall Windows on the same computer; **Free seats** releases it for a new computer.
4. **Revoke** turns off a licence (refunds, chargebacks).

To take card payments on the site later, create a Paddle account and fill in the `CYBERFORT_PADDLE_*`
values; set the Paddle webhook to `https://<your-app>.onrender.com/api/v1/billing/paddle/webhook`
(events: transaction.completed, subscription.*, adjustment.*). Keys are then created and emailed
automatically.

## Trial rules
- A new install gets `CYBERFORT_TRIAL_DAYS` (14) days. Reinstalling on the same computer does not restart it.
- When it ends without a licence: real-time protection, scheduled and manual scans, and updates stop; the
  tray icon turns red and asks for a key. Quarantine and settings are kept.

## Code signing (strongly recommended before advertising)
Without a code-signing certificate Windows SmartScreen shows "Windows protected your PC" for the
installer, and some antivirus products distrust unsigned security software. Add the certificate as
secrets `WINDOWS_CODESIGN_PFX_B64` (base64 of the .pfx) and `WINDOWS_CODESIGN_PASSWORD`; the build then
signs the MSI, the bootstrapper engine and `CyberfortSetup.exe`.

## What updates contain
- **Daily:** YARA rules = CYBERFORT base rules + ReversingLabs open-source rules (MIT licence); with a
  MalwareBazaar key, also SHA-256 signatures of malware first seen in the last 120 days.
- **Every 6 hours:** NVD, CISA KEV, FIRST EPSS, Microsoft (MSRC) and Android bulletin data; installed
  software on every computer is re-checked for known vulnerabilities (shown in `/console/`).
