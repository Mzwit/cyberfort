"""Server-side verification of Google Play Integrity verdicts for Android devices.

Flow: the agent asks for a challenge (a single-use nonce), calls the Play Integrity API on the
device with that nonce, and sends the resulting token here. The backend has Google decrypt and
verify the token (`decodeIntegrityToken`, authenticated with a service account), then checks that
the nonce is the one it issued, unused and fresh, that the verdict is for our package and signing
certificate, and only then records the device verdict.

Mapping to the platform's `device_integrity`:
  MEETS_DEVICE_INTEGRITY (or STRONG) -> "ok"
  only MEETS_BASIC_INTEGRITY         -> "warning"   (e.g. unlocked bootloader, uncertified device)
  no device verdict at all           -> "compromised" (Google could not confirm a genuine Android device)
This is the only path that can mark an Android device "compromised"; on-device root heuristics only
ever report "warning".
"""
from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
import jwt

from app.core.config import Settings

SCOPE = "https://www.googleapis.com/auth/playintegrity"
DECODE_URL = "https://playintegrity.googleapis.com/v1/{package}:decodeIntegrityToken"


class IntegrityNotConfigured(Exception):
    pass


class IntegrityRejected(Exception):
    pass


@dataclass
class Verdict:
    device_integrity: str
    device_labels: list[str]
    app_verdict: str | None
    licensing: str | None
    evaluated_at: datetime

    def as_state(self) -> dict:
        return {"device_integrity": self.device_integrity, "device_labels": self.device_labels,
                "app_verdict": self.app_verdict, "licensing": self.licensing,
                "evaluated_at": self.evaluated_at.isoformat(), "source": "play_integrity"}


class GoogleClient:
    """Minimal OAuth2 service-account client (JWT bearer grant) plus the decode call."""

    def __init__(self, service_account: dict, http: httpx.Client | None = None):
        for k in ("client_email", "private_key", "token_uri"):
            if k not in service_account:
                raise IntegrityNotConfigured(f"service account file lacks {k}")
        self.sa = service_account
        self.http = http or httpx.Client(timeout=30)
        self._token: tuple[str, float] | None = None

    def _access_token(self) -> str:
        if self._token and self._token[1] > time.time() + 60:
            return self._token[0]
        now = int(time.time())
        assertion = jwt.encode({"iss": self.sa["client_email"], "scope": SCOPE, "aud": self.sa["token_uri"],
                                "iat": now, "exp": now + 3600}, self.sa["private_key"], algorithm="RS256")
        r = self.http.post(self.sa["token_uri"], data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion})
        if r.status_code != 200:
            raise IntegrityRejected(f"Google OAuth token request failed: HTTP {r.status_code}")
        body = r.json()
        self._token = (body["access_token"], time.time() + int(body.get("expires_in", 3600)))
        return self._token[0]

    def decode(self, package: str, integrity_token: str) -> dict:
        r = self.http.post(DECODE_URL.format(package=package), json={"integrity_token": integrity_token},
                           headers={"Authorization": f"Bearer {self._access_token()}"})
        if r.status_code == 400:
            raise IntegrityRejected("Google rejected the integrity token as invalid")
        if r.status_code != 200:
            raise IntegrityRejected(f"Play Integrity decode failed: HTTP {r.status_code}")
        payload = r.json().get("tokenPayloadExternal")
        if not isinstance(payload, dict):
            raise IntegrityRejected("Play Integrity response has no payload")
        return payload


_client: GoogleClient | None = None


def client(settings: Settings) -> GoogleClient:
    global _client
    if not settings.play_integrity_package_name or not settings.play_integrity_service_account_file:
        raise IntegrityNotConfigured("Play Integrity verification is not configured on this server")
    if _client is None:
        with open(settings.play_integrity_service_account_file, encoding="utf-8") as fh:
            _client = GoogleClient(json.load(fh))
    return _client


def _b64_equal(a: str, b: str) -> bool:
    def norm(x: str) -> bytes:
        x = x.strip().replace("+", "-").replace("/", "_").rstrip("=")
        return base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
    try:
        return norm(a) == norm(b)
    except (ValueError, TypeError):
        return False


def evaluate(payload: dict, *, nonce: str, package: str, cert_digests: list[str], max_age_s: int,
             now: datetime | None = None) -> Verdict:
    now = now or datetime.now(UTC)
    req = payload.get("requestDetails") or {}
    if req.get("requestPackageName") != package:
        raise IntegrityRejected("verdict was requested for a different package")
    if not _b64_equal(req.get("nonce", ""), nonce):
        raise IntegrityRejected("verdict nonce does not match the issued challenge")
    try:
        ts = int(req["timestampMillis"]) / 1000
    except (KeyError, ValueError, TypeError):
        raise IntegrityRejected("verdict has no timestamp") from None
    age = now.timestamp() - ts
    if age > max_age_s or age < -120:
        raise IntegrityRejected("verdict is too old or from the future")

    app = payload.get("appIntegrity") or {}
    app_verdict = app.get("appRecognitionVerdict")
    if app_verdict != "UNEVALUATED":
        if app.get("packageName") != package:
            raise IntegrityRejected("verdict is for a different app")
        if cert_digests and not any(_b64_equal(d, c) for d in app.get("certificateSha256Digest") or []
                                    for c in cert_digests):
            raise IntegrityRejected("app signing certificate is not one of ours")

    labels = list((payload.get("deviceIntegrity") or {}).get("deviceRecognitionVerdict") or [])
    if "MEETS_DEVICE_INTEGRITY" in labels or "MEETS_STRONG_INTEGRITY" in labels:
        state = "ok"
    elif "MEETS_BASIC_INTEGRITY" in labels:
        state = "warning"
    else:
        state = "compromised"
    if state == "ok" and app_verdict not in ("PLAY_RECOGNIZED", None):
        state = "warning"  # genuine device, but this copy of the app is not the one Play distributed
    licensing = (payload.get("accountDetails") or {}).get("appLicensingVerdict")
    return Verdict(state, labels, app_verdict, licensing, now)
