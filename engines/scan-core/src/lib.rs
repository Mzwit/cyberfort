//! CYBERFORT scan-core: the portable detection engine shared by the Windows service (C ABI) and the
//! Android app (JNI, Phase 4).
//!
//! Design rules:
//! * Every detection carries a method, a confidence in [0, 1] and a human-readable explanation.
//! * Content (signature sets, YARA rules) is loaded only from Ed25519-signed envelopes, verified
//!   *before* the payload is parsed, with anti-rollback and expiry checks.
//! * Clean files produce no findings; the engine never invents results.

pub mod error;
pub mod ffi;
pub mod hash;
pub mod heuristics;
pub mod ml;
pub mod quarantine;
pub mod ransomware;
pub mod reputation;
pub mod scanner;
pub mod sigdb;
pub mod signed;
pub mod verdict;
pub mod yara;

pub use error::{Error, Result};
pub use scanner::{Engine, EngineConfig, ScanReport};
pub use verdict::{DetectionMethod, Finding, Severity, Verdict};

/// The 68-byte EICAR anti-malware test string (harmless by design; used by the AV industry for testing).
pub const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
