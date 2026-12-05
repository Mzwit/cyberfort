# 11. Hardening (Phase 8)

What was hardened, how it is verified, and what is deliberately **not** done yet.

## Portal sessions: httpOnly refresh cookie

- The portal sends `X-Cyberfort-Session: cookie` on login/refresh/logout. In that mode the refresh token is
  never in a response body: it is set as `cf_refresh` (`HttpOnly`, `SameSite=Strict`, `Path=/api/v1/auth`,
  `Secure` outside `environment=development`). The access token stays in memory only.
- Cookie-mode refresh requires the header, so a cross-site form post cannot use the cookie.
- API clients that do not send the header keep the JSON refresh-token flow.
- Verified by `backend/tests/test_cookie_session.py` and the Playwright e2e, which asserts that no token
  is readable from `localStorage`, `sessionStorage` or `document.cookie`.

## Request limits and schema exposure

- ASGI body cap (`CYBERFORT_MAX_REQUEST_BYTES`, default 8 MB) answers 413 before the body is read.
- `/openapi.json` and `/docs` are disabled when `environment=production`.
- Tested in `backend/tests/test_hardening.py`.

## MSRC CVRF ingestion

See [06-cve-workflow.md](06-cve-workflow.md). Parser and matcher are tested against a constructed CVRF
fixture (labelled as such); the live MSRC API is exercised by the `intel-live` CI job, because the
development cloud cannot reach `api.msrc.microsoft.com`.

## Play Integrity (Android)

1. Agent: `POST /api/v1/agent/integrity/challenge` → single-use nonce (valid for `CYBERFORT_PLAY_INTEGRITY_MAX_AGE_SECONDS`, default 10 min; at most 5 open per device).
2. App requests a token from the Play Integrity API with that nonce.
3. Agent: `POST /api/v1/agent/integrity/verdict` with the token. The backend decodes it **with Google**
   (`decodeIntegrityToken`, service-account OAuth) and checks package name, nonce, age, app recognition
   and (optionally) signing-certificate digests.
4. Mapping: `MEETS_DEVICE_INTEGRITY`/`MEETS_STRONG_INTEGRITY` → `ok`; basic only → `warning`; no labels →
   `compromised`; an unrecognised app downgrades `ok` to `warning`. Only this path can mark a device
   `compromised`; heartbeats cannot override a verified verdict.

**Operator requirements / limits:** needs a Google Cloud project linked in Play Console and a service
account (`CYBERFORT_PLAY_INTEGRITY_*` settings); without them the endpoints return 501. The backend side
is tested against a fake Google (`tests/test_play_integrity.py`); the app does not yet call the Play
Integrity library, and nothing has run on a real device.

## Device key binding (proof of possession)

A device secret alone is a bearer credential: copied from disk, it works anywhere. With binding, the
agent holds a **non-exportable EC P-256 key** and every token request is signed:

```
message   = "cyberfort-device-token-v1\n<device_id>\n<timestamp_ms>"
signature = ECDSA-SHA256, DER, base64
```

- Key storage: Android Keystore (StrongBox when present, else TEE); Windows CNG machine key in the
  Microsoft Platform Crypto Provider (TPM) with fallback to the software KSP (non-exportable, but
  OS-protected only; the agent reports which one it got).
- Enrolment sends `device_public_key` (SPKI). Devices enrolled earlier call `POST /agent/bind-key` once.
  An agent cannot replace a bound key (409); recovery is revoke + re-enrol.
- Replay protection: timestamp within ±`CYBERFORT_DEVICE_PROOF_MAX_SKEW_SECONDS` (300) **and** strictly
  greater than the last accepted one. Failures are audited (`proof_missing`, `proof_invalid`,
  `proof_clock_skew`, `proof_replayed`).
- `CYBERFORT_DEVICE_BINDING_REQUIRED=true` refuses unbound enrolments and token requests from unbound
  devices. Default is `false` so existing fleets can migrate first.
- Verified: backend `tests/test_device_binding.py`; Android core unit test + live e2e against a running
  backend (bound enrolment, secret-only request rejected); Windows agent unit tests + live e2e, and a real
  CNG key test on the Windows CI runner. The Android Keystore class compiles in CI but has not run on a
  device.

## mTLS: not implemented (deployment option)

Mutual TLS would need a device PKI (issuing, renewing and revoking per-device client certificates) and
breaks behind TLS-inspecting corporate proxies. Key binding above gives the same "credential is tied to
this device" property at the application layer. If an operator still wants mTLS, it can be added at the
edge (nginx `ssl_verify_client on` for `/api/v1/agent/` only) without backend changes; CYBERFORT does not
ship a CA or certificate issuance for it.
