//! Encrypted quarantine vault.
//!
//! Each item is stored as `<id>.bin` (12-byte nonce || AES-256-GCM ciphertext, AAD = id) plus
//! `<id>.json` metadata. Encryption keeps quarantined malware inert (no accidental execution, no
//! re-detection by other scanners) and makes tampering detectable. The 32-byte vault key is supplied
//! by the host: DPAPI (LocalMachine, service-only ACL) on Windows, Android Keystore on Android.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result, io_err};
use crate::hash::sha256_bytes;

pub const MAX_QUARANTINE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
}

pub struct Vault {
    dir: PathBuf,
    cipher: Aes256Gcm,
}

fn valid_id(id: &str) -> Result<()> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(Error::Invalid("invalid quarantine id".into()))
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(io_err(&tmp))?;
        f.write_all(data).map_err(io_err(&tmp))?;
        f.sync_all().map_err(io_err(&tmp))?;
    }
    fs::rename(&tmp, path).map_err(io_err(path))
}

impl Vault {
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<Self> {
        fs::create_dir_all(dir).map_err(io_err(dir))?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| Error::Crypto(e.to_string()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            cipher,
        })
    }

    fn paths(&self, id: &str) -> (PathBuf, PathBuf) {
        (
            self.dir.join(format!("{id}.bin")),
            self.dir.join(format!("{id}.json")),
        )
    }

    /// Moves `path` into the vault. The original is removed only after the encrypted copy is durable.
    pub fn quarantine(&self, path: &Path, threat_name: &str) -> Result<QuarantineRecord> {
        let meta = fs::symlink_metadata(path).map_err(io_err(path))?;
        if !meta.is_file() {
            return Err(Error::Invalid(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        if meta.len() > MAX_QUARANTINE_BYTES {
            return Err(Error::Invalid("file too large to quarantine".into()));
        }
        let data = fs::read(path).map_err(io_err(path))?;
        let mut idb = [0u8; 16];
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut idb).map_err(|e| Error::Crypto(e.to_string()))?;
        getrandom::fill(&mut nonce).map_err(|e| Error::Crypto(e.to_string()))?;
        let id = hex::encode(idb);
        let ct = self
            .cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &data,
                    aad: id.as_bytes(),
                },
            )
            .map_err(|e| Error::Crypto(e.to_string()))?;
        let record = QuarantineRecord {
            id: id.clone(),
            original_path: path.display().to_string(),
            sha256: sha256_bytes(&data),
            size: data.len() as u64,
            threat_name: threat_name.to_string(),
            quarantined_at: Utc::now(),
        };
        let (bin, json) = self.paths(&id);
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        write_atomic(&bin, &blob)?;
        write_atomic(
            &json,
            &serde_json::to_vec_pretty(&record).expect("serialisable"),
        )?;
        if let Err(e) = fs::remove_file(path) {
            // Could not remove (e.g. file locked by a running process): roll back so we never report a
            // file as quarantined while it is still in place. The Windows service then retries or
            // schedules removal at reboot via MoveFileEx(MOVEFILE_DELAY_UNTIL_REBOOT).
            let _ = fs::remove_file(&bin);
            let _ = fs::remove_file(&json);
            return Err(Error::Io {
                path: path.display().to_string(),
                source: e,
            });
        }
        Ok(record)
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_err(&self.dir))? {
            let p = entry.map_err(io_err(&self.dir))?.path();
            if p.extension().and_then(|e| e.to_str()) == Some("json") {
                let raw = fs::read(&p).map_err(io_err(&p))?;
                if let Ok(r) = serde_json::from_slice::<QuarantineRecord>(&raw) {
                    out.push(r);
                }
            }
        }
        out.sort_by_key(|r| r.quarantined_at);
        Ok(out)
    }

    fn record(&self, id: &str) -> Result<QuarantineRecord> {
        valid_id(id)?;
        let (_, json) = self.paths(id);
        let raw = fs::read(&json).map_err(io_err(&json))?;
        serde_json::from_slice(&raw).map_err(|e| Error::Invalid(e.to_string()))
    }

    /// Decrypts, verifies the SHA-256 and writes the file back. Refuses to overwrite unless asked.
    pub fn restore(&self, id: &str, overwrite: bool) -> Result<PathBuf> {
        let rec = self.record(id)?;
        let (bin, json) = self.paths(id);
        let blob = fs::read(&bin).map_err(io_err(&bin))?;
        if blob.len() < 12 {
            return Err(Error::Crypto("vault item truncated".into()));
        }
        let nonce: [u8; 12] = blob[..12].try_into().expect("12 bytes");
        let pt = self
            .cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &blob[12..],
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| {
                Error::Crypto("vault item failed authentication (tampered or wrong key)".into())
            })?;
        if sha256_bytes(&pt) != rec.sha256 {
            return Err(Error::Crypto("restored content hash mismatch".into()));
        }
        let dest = PathBuf::from(&rec.original_path);
        if dest.exists() && !overwrite {
            return Err(Error::Rejected(format!(
                "{} already exists",
                dest.display()
            )));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(io_err(parent))?;
        }
        write_atomic(&dest, &pt)?;
        fs::remove_file(&bin).map_err(io_err(&bin))?;
        fs::remove_file(&json).map_err(io_err(&json))?;
        Ok(dest)
    }

    /// Permanently deletes a vault item.
    pub fn delete(&self, id: &str) -> Result<()> {
        self.record(id)?;
        let (bin, json) = self.paths(id);
        fs::remove_file(&bin).map_err(io_err(&bin))?;
        fs::remove_file(&json).map_err(io_err(&json))
    }
}
