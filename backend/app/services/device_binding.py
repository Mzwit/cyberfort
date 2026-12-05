"""Device key binding (proof of possession for device tokens).

The agent generates an EC P-256 key pair in hardware-backed, non-exportable storage (Android Keystore,
Windows CNG with the Platform Crypto Provider/TPM when present) and registers the public key. From then
on a token request must include an ECDSA-SHA256 signature over

    cyberfort-device-token-v1\\n<device_id>\\n<timestamp_ms>

so a copied device secret is useless without the device's key. Replays are rejected because the
timestamp must be within the allowed clock skew *and* strictly greater than the last accepted one.
"""
import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROOF_CONTEXT = "cyberfort-device-token-v1"
MAX_KEY_B64 = 400


class BindingError(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def load_public_key(spki_b64: str) -> ec.EllipticCurvePublicKey:
    """Parse and validate a base64 SubjectPublicKeyInfo; only EC P-256 is accepted."""
    if len(spki_b64) > MAX_KEY_B64:
        raise BindingError("key_too_large")
    try:
        der = base64.b64decode(spki_b64, validate=True)
        key = serialization.load_der_public_key(der)
    except (binascii.Error, ValueError) as exc:
        raise BindingError("key_unparseable") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise BindingError("key_not_p256")
    return key


def normalise_public_key(spki_b64: str) -> str:
    key = load_public_key(spki_b64)
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(der).decode()


def proof_message(device_id: str, timestamp_ms: int) -> bytes:
    return f"{PROOF_CONTEXT}\n{device_id}\n{timestamp_ms}".encode()


def verify_proof(*, spki_b64: str, device_id: str, timestamp_ms: int, signature_b64: str,
                 now_ms: int, last_ms: int | None, max_skew_s: int) -> None:
    """Raise BindingError unless the signature is valid, fresh and newer than the last accepted proof."""
    if abs(now_ms - timestamp_ms) > max_skew_s * 1000:
        raise BindingError("proof_clock_skew")
    if last_ms is not None and timestamp_ms <= last_ms:
        raise BindingError("proof_replayed")
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except binascii.Error as exc:
        raise BindingError("proof_malformed") from exc
    try:
        load_public_key(spki_b64).verify(sig, proof_message(device_id, timestamp_ms), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise BindingError("proof_invalid") from exc
