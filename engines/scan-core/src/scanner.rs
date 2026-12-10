//! File and directory scanning: hash → signature lookup → YARA → static heuristics.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{Error, Result, io_err};
use crate::hash::sha256_file;
use crate::heuristics;
use crate::ml;
use crate::sigdb::SignatureDb;
use crate::signed::{self, TrustStore};
use crate::verdict::{DetectionMethod, Finding, Severity, Verdict};
use crate::yara::YaraEngine;

pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Files larger than this are skipped and reported as errors (never silently ignored).
    pub max_file_size: u64,
    /// Bytes read into memory for YARA and heuristics (hashing always covers the whole file).
    pub max_content_scan: usize,
    pub yara_timeout_secs: u64,
    /// Path prefixes excluded by policy.
    pub exclusions: Vec<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            max_file_size: 512 * 1024 * 1024,
            max_content_scan: 64 * 1024 * 1024,
            yara_timeout_secs: 10,
            exclusions: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileResult {
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
    pub cached: bool,
}

impl FileResult {
    /// Highest-confidence finding, preferring definitive methods.
    pub fn primary(&self) -> Option<&Finding> {
        self.findings.iter().max_by(|a, b| {
            (a.verdict() == Verdict::Malicious, a.confidence)
                .partial_cmp(&(b.verdict() == Verdict::Malicious, b.confidence))
                .unwrap()
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub objects_scanned: u64,
    pub engine_version: String,
    pub signature_version: Option<u64>,
    pub yara_version: Option<u64>,
    #[serde(default)]
    pub ml_model_version: Option<u64>,
    /// Non-clean results only (malicious, suspicious, error).
    pub results: Vec<FileResult>,
}

impl ScanReport {
    /// Converts to the backend's `POST /api/v1/agent/scans` body.
    pub fn to_backend_json(&self, client_scan_id: &str, scan_type: &str) -> serde_json::Value {
        let results: Vec<serde_json::Value> = self.results.iter().map(|r| {
            let p = r.primary();
            let threat = p.filter(|_| r.verdict != Verdict::Error).map(|f| serde_json::json!({
                "threat_name": f.threat_name, "family": f.family, "severity": f.severity,
                "detection_method": f.method, "confidence": f.confidence, "explanation": f.explanation,
                "action_taken": "none",
            }));
            serde_json::json!({
                "object_path": r.path, "sha256": r.sha256, "verdict": r.verdict,
                "detection_method": p.map(|f| f.method), "threat_name": p.map(|f| f.threat_name.clone()),
                "confidence": p.map(|f| f.confidence),
                "explanation": r.error.clone().or_else(|| p.map(|f| f.explanation.clone())),
                "threat": threat,
            })
        }).collect();
        serde_json::json!({
            "client_scan_id": client_scan_id, "scan_type": scan_type, "status": "completed",
            "started_at": self.started_at, "finished_at": self.finished_at,
            "objects_scanned": self.objects_scanned, "engine_version": self.engine_version,
            "signature_version": self.signature_version.map(|v| v.to_string()), "results": results,
        })
    }
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct CacheKey {
    path: PathBuf,
    size: u64,
    mtime_ns: u128,
}

struct CacheEntry {
    content_versions: (u64, u64, u64),
    result: FileResult,
}

struct LoadedModel {
    version: u64,
    model: ml::Model,
    names: Vec<String>,
}

pub struct Engine {
    cfg: EngineConfig,
    trust: TrustStore,
    sigdb: Option<SignatureDb>,
    yara: Option<YaraEngine>,
    ml: Option<LoadedModel>,
    reputation: Option<crate::reputation::DomainBlocklist>,
    cache: Mutex<HashMap<CacheKey, CacheEntry>>,
}

impl Engine {
    pub fn new(cfg: EngineConfig, trust: TrustStore) -> Self {
        Self {
            cfg,
            trust,
            sigdb: None,
            yara: None,
            ml: None,
            reputation: None,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Load (or replace) the signature set from a signed package. Never accepts an older version.
    pub fn load_signatures(&mut self, package: &[u8]) -> Result<u64> {
        let min = self.sigdb.as_ref().map(|d| d.version()).unwrap_or(0);
        let v = signed::verify(package, &self.trust, "signatures", min, Utc::now())?;
        self.sigdb = Some(SignatureDb::from_content(v.manifest.version, &v.content)?);
        Ok(v.manifest.version)
    }

    pub fn load_yara(&mut self, package: &[u8]) -> Result<u64> {
        let min = self.yara.as_ref().map(|y| y.version()).unwrap_or(0);
        let v = signed::verify(package, &self.trust, "yara", min, Utc::now())?;
        self.yara = Some(YaraEngine::compile(
            v.manifest.version,
            &v.content,
            Duration::from_secs(self.cfg.yara_timeout_secs),
        )?);
        Ok(v.manifest.version)
    }

    /// Load (or replace) the static PE classifier from a signed `ml_model` package. The model must
    /// have been trained on this engine's feature layout.
    pub fn load_ml_model(&mut self, package: &[u8]) -> Result<u64> {
        let min = self.ml.as_ref().map(|m| m.version).unwrap_or(0);
        let v = signed::verify(package, &self.trust, "ml_model", min, Utc::now())?;
        let model = ml::Model::from_json(&v.content)?;
        if model.feature_version != ml::FEATURE_VERSION
            || model.n_features != ml::features::dimension()
        {
            return Err(Error::Invalid(format!(
                "ml model {} expects feature v{} ({} features); engine provides v{} ({})",
                model.model_id,
                model.feature_version,
                model.n_features,
                ml::FEATURE_VERSION,
                ml::features::dimension()
            )));
        }
        self.ml = Some(LoadedModel {
            version: v.manifest.version,
            model,
            names: ml::features::feature_names(),
        });
        Ok(v.manifest.version)
    }

    /// Load (or replace) the web-protection domain list from a signed `reputation` package.
    pub fn load_reputation(&mut self, package: &[u8]) -> Result<u64> {
        let min = self.reputation.as_ref().map(|r| r.version()).unwrap_or(0);
        let v = signed::verify(package, &self.trust, "reputation", min, Utc::now())?;
        self.reputation = Some(crate::reputation::DomainBlocklist::from_content(
            v.manifest.version,
            &v.content,
        )?);
        Ok(v.manifest.version)
    }

    pub fn reputation(&self) -> Option<&crate::reputation::DomainBlocklist> {
        self.reputation.as_ref()
    }

    pub fn ml_model_version(&self) -> Option<u64> {
        self.ml.as_ref().map(|m| m.version)
    }

    fn ml_finding(&self, data: &[u8]) -> Option<Finding> {
        let lm = self.ml.as_ref()?;
        let f = ml::extract(data);
        if !f.is_pe {
            return None;
        }
        let s = lm.model.score(&f.values).ok()?;
        if s.probability < lm.model.threshold {
            return None;
        }
        let top: Vec<String> = s
            .contributions
            .iter()
            .filter(|c| c.contribution > 0.0)
            .take(3)
            .map(|c| {
                format!(
                    "{} = {} (+{:.2})",
                    f.describe(c.feature, &lm.names),
                    fmt_value(c.value),
                    c.contribution
                )
            })
            .collect();
        Some(Finding {
            method: DetectionMethod::Ml,
            threat_name: "ML.PE.Suspicious".into(),
            family: None,
            severity: Severity::Medium,
            confidence: s.probability as f32,
            explanation: format!(
                "static ML model '{}' scored {:.3} (reporting threshold {:.3}); largest contributing features \
                 (Saabas path attribution, not SHAP): {}. A model score alone is never treated as malicious.",
                lm.model.model_id,
                s.probability,
                lm.model.threshold,
                if top.is_empty() {
                    "none".to_string()
                } else {
                    top.join("; ")
                }
            ),
        })
    }

    pub fn signature_version(&self) -> Option<u64> {
        self.sigdb.as_ref().map(|d| d.version())
    }

    pub fn yara_version(&self) -> Option<u64> {
        self.yara.as_ref().map(|y| y.version())
    }

    fn versions(&self) -> (u64, u64, u64) {
        (
            self.signature_version().unwrap_or(0),
            self.yara_version().unwrap_or(0),
            self.ml_model_version().unwrap_or(0),
        )
    }

    pub fn has_content(&self) -> bool {
        self.sigdb.is_some() || self.yara.is_some() || self.ml.is_some()
    }

    fn excluded(&self, path: &Path) -> bool {
        let s = path.display().to_string().to_ascii_lowercase();
        self.cfg
            .exclusions
            .iter()
            .any(|e| s.starts_with(&e.to_ascii_lowercase()))
    }

    fn error_result(path: &Path, size: u64, msg: String) -> FileResult {
        FileResult {
            path: path.display().to_string(),
            sha256: None,
            size,
            verdict: Verdict::Error,
            findings: vec![],
            error: Some(msg),
            cached: false,
        }
    }

    pub fn scan_file(&self, path: &Path) -> FileResult {
        match self.scan_file_inner(path) {
            Ok(r) => r,
            Err(e) => Self::error_result(path, 0, e.to_string()),
        }
    }

    fn scan_file_inner(&self, path: &Path) -> Result<FileResult> {
        let meta = fs::metadata(path).map_err(io_err(path))?;
        if meta.len() > self.cfg.max_file_size {
            return Ok(Self::error_result(
                path,
                meta.len(),
                format!("skipped: larger than {} bytes", self.cfg.max_file_size),
            ));
        }
        let key = CacheKey {
            path: path.to_path_buf(),
            size: meta.len(),
            mtime_ns: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        };
        let versions = self.versions();
        if let Some(hit) = self.cache.lock().unwrap().get(&key) {
            if hit.content_versions == versions {
                let mut r = hit.result.clone();
                r.cached = true;
                return Ok(r);
            }
        }
        let (sha, size) = sha256_file(path)?;
        let mut findings = Vec::new();
        if let Some(f) = self.sigdb.as_ref().and_then(|db| db.lookup(&sha)) {
            findings.push(f);
        }
        if findings.is_empty() {
            let data = read_prefix(path, self.cfg.max_content_scan)?;
            if let Some(y) = &self.yara {
                match y.scan(&data) {
                    Ok(f) => findings.extend(f),
                    Err(Error::Yara(msg)) if msg.contains("timeout") => {
                        return Ok(FileResult {
                            sha256: Some(sha),
                            ..Self::error_result(path, size, format!("YARA scan timed out: {msg}"))
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
            if heuristics::is_pe(&data) {
                findings.extend(heuristics::analyse_pe(&data));
                findings.extend(self.ml_finding(&data));
            } else if heuristics::looks_like_script(path.extension().and_then(|e| e.to_str())) {
                findings.extend(heuristics::analyse_script(&data));
            }
        }
        let verdict = if findings.iter().any(|f| f.verdict() == Verdict::Malicious) {
            Verdict::Malicious
        } else if findings.is_empty() {
            Verdict::Clean
        } else {
            Verdict::Suspicious
        };
        let result = FileResult {
            path: path.display().to_string(),
            sha256: Some(sha),
            size,
            verdict,
            findings,
            error: None,
            cached: false,
        };
        self.cache.lock().unwrap().insert(
            key,
            CacheEntry {
                content_versions: versions,
                result: result.clone(),
            },
        );
        Ok(result)
    }

    /// Scans a file or a directory tree (symlinks not followed). Unreadable entries are reported as errors.
    pub fn scan_path(&self, root: &Path) -> ScanReport {
        let started_at = Utc::now();
        let mut results = Vec::new();
        let mut scanned = 0u64;
        for entry in WalkDir::new(root).follow_links(false).into_iter() {
            match entry {
                Ok(e) if e.file_type().is_file() => {
                    if self.excluded(e.path()) {
                        continue;
                    }
                    scanned += 1;
                    let r = self.scan_file(e.path());
                    if r.verdict != Verdict::Clean {
                        results.push(r);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    let p = err
                        .path()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(|| root.to_path_buf());
                    results.push(Self::error_result(&p, 0, format!("cannot read: {err}")));
                }
            }
        }
        ScanReport {
            started_at,
            finished_at: Utc::now(),
            objects_scanned: scanned,
            engine_version: ENGINE_VERSION.to_string(),
            signature_version: self.signature_version(),
            yara_version: self.yara_version(),
            ml_model_version: self.ml_model_version(),
            results,
        }
    }
}

fn fmt_value(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 {
        format!("{}", v as i64)
    } else {
        format!("{v:.4}")
    }
}

fn read_prefix(path: &Path, max: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = fs::File::open(path).map_err(io_err(path))?;
    let mut buf = Vec::new();
    f.take(max as u64)
        .read_to_end(&mut buf)
        .map_err(io_err(path))?;
    Ok(buf)
}
