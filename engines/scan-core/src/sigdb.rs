//! Hash signature database, loaded only from a verified `signatures` package.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::verdict::{DetectionMethod, Finding, Severity};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub sha256: String,
    pub name: String,
    #[serde(default)]
    pub family: Option<String>,
    pub severity: Severity,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignatureSetContent {
    pub entries: Vec<SignatureEntry>,
}

#[derive(Debug, Default)]
pub struct SignatureDb {
    version: u64,
    by_hash: HashMap<[u8; 32], SignatureEntry>,
}

impl SignatureDb {
    pub fn from_content(version: u64, content: &str) -> Result<Self> {
        let parsed: SignatureSetContent = serde_json::from_str(content)
            .map_err(|e| Error::Invalid(format!("signature set: {e}")))?;
        let mut by_hash = HashMap::with_capacity(parsed.entries.len());
        for e in parsed.entries {
            let raw: [u8; 32] = hex::decode(e.sha256.to_ascii_lowercase())
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| {
                    Error::Invalid(format!("bad sha256 in signature set: {}", e.sha256))
                })?;
            by_hash.insert(raw, e);
        }
        Ok(Self { version, by_hash })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    pub fn lookup(&self, sha256_hex: &str) -> Option<Finding> {
        let raw: [u8; 32] = hex::decode(sha256_hex).ok()?.try_into().ok()?;
        self.by_hash.get(&raw).map(|e| Finding {
            method: DetectionMethod::Signature,
            threat_name: e.name.clone(),
            family: e.family.clone(),
            severity: e.severity,
            confidence: 1.0,
            explanation: format!(
                "SHA-256 {sha256_hex} matches known-malicious signature '{}' (signature set v{})",
                e.name, self.version
            ),
        })
    }
}
