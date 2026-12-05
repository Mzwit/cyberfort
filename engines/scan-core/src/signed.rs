//! Signed content envelopes (signature sets, YARA rules, policies, models, app components).
//!
//! Wire format (JSON):
//! `{"format":1,"key_id":"...","payload":"<base64>","signature":"<base64 Ed25519>"}`
//! The signature covers `DOMAIN || payload_bytes`. The payload is only parsed after the signature
//! verifies, so a malicious package cannot reach the JSON parser or the YARA compiler.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hash::sha256_bytes;

const DOMAIN: &[u8] = b"CYBERFORT-PKG-v1\0";
const MAX_ENVELOPE: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub format: u32,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// signatures | yara | policy | reputation | cve_rules | ml_model | app
    pub component: String,
    pub channel: String,
    /// Monotonic per (component, channel). Older versions are refused (anti-rollback).
    pub version: u64,
    pub created_at: DateTime<Utc>,
    /// After this time a package may still be *used* if already installed, but is never *installed*
    /// (protects against freeze attacks where an attacker replays an old-but-valid package).
    pub expires_at: DateTime<Utc>,
    pub content_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Payload {
    manifest: Manifest,
    content: String,
}

#[derive(Debug, Clone)]
pub struct Verified {
    pub manifest: Manifest,
    pub content: String,
    pub expired: bool,
}

/// Public keys the endpoint trusts, pinned at install time and rotated only via signed metadata.
#[derive(Debug, Default, Clone)]
pub struct TrustStore {
    keys: HashMap<String, VerifyingKey>,
    revoked: HashSet<String>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_key_hex(&mut self, key_id: &str, public_hex: &str) -> Result<()> {
        let bytes: [u8; 32] = hex::decode(public_hex)
            .map_err(|e| Error::Invalid(format!("public key hex: {e}")))?
            .try_into()
            .map_err(|_| Error::Invalid("public key must be 32 bytes".into()))?;
        let vk = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| Error::Invalid(format!("public key: {e}")))?;
        self.keys.insert(key_id.to_string(), vk);
        Ok(())
    }

    pub fn revoke(&mut self, key_id: &str) {
        self.revoked.insert(key_id.to_string());
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Verify an envelope and return its manifest and content.
///
/// * `component` must match the manifest (a YARA package cannot be loaded as a signature set).
/// * `min_version`: packages with a lower version are rejected (anti-rollback).
pub fn verify(
    bytes: &[u8],
    trust: &TrustStore,
    component: &str,
    min_version: u64,
    now: DateTime<Utc>,
) -> Result<Verified> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Rejected("envelope too large".into()));
    }
    let env: Envelope =
        serde_json::from_slice(bytes).map_err(|e| Error::Invalid(format!("envelope: {e}")))?;
    if env.format != 1 {
        return Err(Error::Rejected(format!(
            "unsupported envelope format {}",
            env.format
        )));
    }
    if trust.revoked.contains(&env.key_id) {
        return Err(Error::BadSignature(format!(
            "signing key {} is revoked",
            env.key_id
        )));
    }
    let vk = trust
        .keys
        .get(&env.key_id)
        .ok_or_else(|| Error::BadSignature(format!("unknown signing key {}", env.key_id)))?;
    let payload = B64
        .decode(env.payload.as_bytes())
        .map_err(|e| Error::Invalid(format!("payload base64: {e}")))?;
    let sig_bytes = B64
        .decode(env.signature.as_bytes())
        .map_err(|e| Error::Invalid(format!("signature base64: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|e| Error::BadSignature(e.to_string()))?;
    let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&payload);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| Error::BadSignature("signature does not match".into()))?;

    // Only now is the payload trusted enough to parse.
    let p: Payload =
        serde_json::from_slice(&payload).map_err(|e| Error::Invalid(format!("payload: {e}")))?;
    if p.manifest.component != component {
        return Err(Error::Rejected(format!(
            "expected component {component}, got {}",
            p.manifest.component
        )));
    }
    if p.manifest.version < min_version {
        return Err(Error::Rejected(format!(
            "downgrade refused: package version {} < installed {}",
            p.manifest.version, min_version
        )));
    }
    if sha256_bytes(p.content.as_bytes()) != p.manifest.content_sha256 {
        return Err(Error::Rejected(
            "content hash does not match manifest".into(),
        ));
    }
    let expired = now > p.manifest.expires_at;
    Ok(Verified {
        manifest: p.manifest,
        content: p.content,
        expired,
    })
}

/// Verify for *installation*: like [`verify`] but also refuses expired packages and same-version reinstalls.
pub fn verify_for_install(
    bytes: &[u8],
    trust: &TrustStore,
    component: &str,
    installed: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Verified> {
    let floor = installed.map(|v| v + 1).unwrap_or(0);
    let v = verify(bytes, trust, component, floor, now)?;
    if v.expired {
        return Err(Error::Rejected(
            "package metadata has expired (possible freeze/replay attack)".into(),
        ));
    }
    Ok(v)
}

/// Signing is a release-pipeline operation; the private key lives in an HSM/KMS, never on endpoints.
pub fn sign(
    signing_key: &SigningKey,
    key_id: &str,
    mut manifest: Manifest,
    content: &str,
) -> Vec<u8> {
    manifest.content_sha256 = sha256_bytes(content.as_bytes());
    let payload = serde_json::to_vec(&Payload {
        manifest,
        content: content.to_string(),
    })
    .expect("serialisable");
    let mut msg = Vec::with_capacity(DOMAIN.len() + payload.len());
    msg.extend_from_slice(DOMAIN);
    msg.extend_from_slice(&payload);
    let sig = signing_key.sign(&msg);
    serde_json::to_vec_pretty(&Envelope {
        format: 1,
        key_id: key_id.to_string(),
        payload: B64.encode(&payload),
        signature: B64.encode(sig.to_bytes()),
    })
    .expect("serialisable")
}

pub fn generate_signing_key() -> Result<SigningKey> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| Error::Crypto(e.to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn signing_key_from_hex(h: &str) -> Result<SigningKey> {
    let seed: [u8; 32] = hex::decode(h.trim())
        .map_err(|e| Error::Invalid(e.to_string()))?
        .try_into()
        .map_err(|_| Error::Invalid("signing key must be 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn manifest(component: &str, version: u64) -> Manifest {
        let now = Utc::now();
        Manifest {
            component: component.into(),
            channel: "stable".into(),
            version,
            created_at: now,
            expires_at: now + Duration::days(7),
            content_sha256: String::new(),
        }
    }

    fn setup() -> (SigningKey, TrustStore) {
        let sk = generate_signing_key().unwrap();
        let mut t = TrustStore::new();
        t.add_key_hex("k1", &hex::encode(sk.verifying_key().to_bytes()))
            .unwrap();
        (sk, t)
    }

    #[test]
    fn round_trip() {
        let (sk, t) = setup();
        let pkg = sign(
            &sk,
            "k1",
            manifest("yara", 5),
            "rule x { condition: false }",
        );
        let v = verify(&pkg, &t, "yara", 0, Utc::now()).unwrap();
        assert_eq!(v.manifest.version, 5);
        assert!(!v.expired);
    }

    #[test]
    fn tampered_payload_rejected() {
        let (sk, t) = setup();
        let pkg = sign(
            &sk,
            "k1",
            manifest("yara", 1),
            "rule x { condition: false }",
        );
        let mut env: Envelope = serde_json::from_slice(&pkg).unwrap();
        let mut payload = B64.decode(&env.payload).unwrap();
        let i = payload.len() / 2;
        payload[i] ^= 1;
        env.payload = B64.encode(payload);
        let err = verify(
            &serde_json::to_vec(&env).unwrap(),
            &t,
            "yara",
            0,
            Utc::now(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::BadSignature(_)), "{err}");
    }

    #[test]
    fn wrong_key_unknown_key_and_revoked_key() {
        let (_, t) = setup();
        let attacker = generate_signing_key().unwrap();
        let pkg = sign(&attacker, "k1", manifest("yara", 1), "x");
        assert!(matches!(
            verify(&pkg, &t, "yara", 0, Utc::now()),
            Err(Error::BadSignature(_))
        ));
        let pkg = sign(&attacker, "k9", manifest("yara", 1), "x");
        assert!(matches!(
            verify(&pkg, &t, "yara", 0, Utc::now()),
            Err(Error::BadSignature(_))
        ));
        let (sk, mut t2) = setup();
        t2.revoke("k1");
        let pkg = sign(&sk, "k1", manifest("yara", 1), "x");
        assert!(matches!(
            verify(&pkg, &t2, "yara", 0, Utc::now()),
            Err(Error::BadSignature(_))
        ));
    }

    #[test]
    fn downgrade_component_and_expiry() {
        let (sk, t) = setup();
        let pkg = sign(&sk, "k1", manifest("signatures", 3), "{}");
        assert!(matches!(
            verify(&pkg, &t, "yara", 0, Utc::now()),
            Err(Error::Rejected(_))
        ));
        assert!(matches!(
            verify_for_install(&pkg, &t, "signatures", Some(3), Utc::now()),
            Err(Error::Rejected(_))
        ));
        assert!(matches!(
            verify_for_install(&pkg, &t, "signatures", Some(7), Utc::now()),
            Err(Error::Rejected(_))
        ));
        assert!(verify_for_install(&pkg, &t, "signatures", Some(2), Utc::now()).is_ok());
        let later = Utc::now() + Duration::days(30);
        let v = verify(&pkg, &t, "signatures", 0, later).unwrap();
        assert!(v.expired); // still loadable when already installed (offline devices keep protection)
        assert!(matches!(
            verify_for_install(&pkg, &t, "signatures", None, later),
            Err(Error::Rejected(_))
        ));
    }
}
