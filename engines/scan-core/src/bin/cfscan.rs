//! `cfscan`: command-line front end for the scan engine and the content-signing tool used by the
//! release pipeline. Signing keys are never shipped to endpoints.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use std::io::Write;

use cyberfort_scan_core::ml;
use cyberfort_scan_core::quarantine::Vault;
use cyberfort_scan_core::signed::{self, Manifest, TrustStore};
use cyberfort_scan_core::{Engine, EngineConfig, Verdict};

#[derive(Parser)]
#[command(name = "cfscan", version, about = "CYBERFORT scan engine CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate an Ed25519 signing key (pipeline use). Writes the secret to FILE and prints the public key.
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign a content file into a package envelope.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        key_id: String,
        #[arg(long)]
        component: String,
        #[arg(long, default_value = "stable")]
        channel: String,
        #[arg(long)]
        version: u64,
        #[arg(long, default_value_t = 14)]
        expires_days: i64,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a package and print its manifest.
    Verify {
        #[arg(long = "trust", value_parser = parse_kv)]
        trust: Vec<(String, String)>,
        #[arg(long)]
        component: String,
        package: PathBuf,
    },
    /// Scan a file or directory. Exit code 0 = clean, 1 = suspicious, 2 = malicious, 3 = errors only, 4 = usage error.
    Scan {
        #[arg(long = "trust", value_parser = parse_kv)]
        trust: Vec<(String, String)>,
        #[arg(long)]
        signatures: Option<PathBuf>,
        #[arg(long)]
        yara: Option<PathBuf>,
        /// Signed `ml_model` package (static PE classifier; can only raise "suspicious")
        #[arg(long)]
        ml_model: Option<PathBuf>,
        /// Print the body for POST /api/v1/agent/scans instead of the raw report
        #[arg(long)]
        backend_json: bool,
        path: PathBuf,
    },
    /// Move a file into the encrypted quarantine vault (key = 64 hex chars in KEYFILE).
    Quarantine {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        threat: String,
        file: PathBuf,
    },
    /// Restore a quarantined item by id.
    Restore {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        overwrite: bool,
        id: String,
    },
    /// Extract the versioned static feature vector of files (ML training pipeline). Writes one JSON
    /// object per line: {path, sha256, feature_version, is_pe, features|error}.
    Features {
        /// File listing input paths, one per line (in addition to positional paths)
        #[arg(long)]
        list: Option<PathBuf>,
        /// Bytes read per file (same limit the engine uses when scanning)
        #[arg(long, default_value_t = 64 * 1024 * 1024)]
        max_bytes: usize,
        paths: Vec<PathBuf>,
    },
    /// Print feature names of the current feature version as a JSON array.
    FeatureNames,
    /// Score files with an *unsigned* model JSON (development and parity testing only; the engine
    /// loads models exclusively from signed packages). One JSON object per line.
    MlEval {
        #[arg(long)]
        model: PathBuf,
        /// Number of top contributions to print
        #[arg(long, default_value_t = 5)]
        top: usize,
        paths: Vec<PathBuf>,
    },
    /// List vault items.
    List {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key: PathBuf,
    },
}

fn parse_kv(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .ok_or_else(|| "expected KEY_ID=PUBLIC_HEX".into())
}

fn trust_store(pairs: &[(String, String)]) -> Result<TrustStore, String> {
    let mut t = TrustStore::new();
    for (k, v) in pairs {
        t.add_key_hex(k, v).map_err(|e| e.to_string())?;
    }
    if t.is_empty() {
        return Err("at least one --trust KEY_ID=PUBLIC_HEX is required".into());
    }
    Ok(t)
}

fn vault_key(path: &PathBuf) -> Result<[u8; 32], String> {
    let h = fs::read_to_string(path).map_err(|e| e.to_string())?;
    hex::decode(h.trim())
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "vault key must be 32 bytes".to_string())
}

/// Reads up to `max` bytes and hashes the whole file.
fn read_prefix(p: &PathBuf, max: usize) -> Result<(Vec<u8>, String), String> {
    use std::io::Read;
    let (sha, _) = cyberfort_scan_core::hash::sha256_file(p).map_err(|e| e.to_string())?;
    let f = fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut buf = Vec::new();
    f.take(max as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok((buf, sha))
}

fn run(cli: Cli) -> Result<u8, String> {
    match cli.cmd {
        Cmd::Keygen { out } => {
            let sk = signed::generate_signing_key().map_err(|e| e.to_string())?;
            fs::write(&out, hex::encode(sk.to_bytes())).map_err(|e| e.to_string())?;
            println!("{}", hex::encode(sk.verifying_key().to_bytes()));
            Ok(0)
        }
        Cmd::Sign {
            key,
            key_id,
            component,
            channel,
            version,
            expires_days,
            input,
            out,
        } => {
            let sk =
                signed::signing_key_from_hex(&fs::read_to_string(&key).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let content = fs::read_to_string(&input).map_err(|e| e.to_string())?;
            let now = Utc::now();
            let m = Manifest {
                component,
                channel,
                version,
                created_at: now,
                expires_at: now + Duration::days(expires_days),
                content_sha256: String::new(),
            };
            fs::write(&out, signed::sign(&sk, &key_id, m, &content)).map_err(|e| e.to_string())?;
            Ok(0)
        }
        Cmd::Verify {
            trust,
            component,
            package,
        } => {
            let t = trust_store(&trust)?;
            let v = signed::verify(
                &fs::read(&package).map_err(|e| e.to_string())?,
                &t,
                &component,
                0,
                Utc::now(),
            )
            .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&v.manifest).unwrap());
            if v.expired {
                eprintln!("warning: package metadata has expired");
            }
            Ok(0)
        }
        Cmd::Scan {
            trust,
            signatures,
            yara,
            ml_model,
            backend_json,
            path,
        } => {
            let mut eng = Engine::new(EngineConfig::default(), trust_store(&trust)?);
            if let Some(p) = signatures {
                eng.load_signatures(&fs::read(&p).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("signatures: {e}"))?;
            }
            if let Some(p) = yara {
                eng.load_yara(&fs::read(&p).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("yara: {e}"))?;
            }
            if let Some(p) = ml_model {
                eng.load_ml_model(&fs::read(&p).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("ml_model: {e}"))?;
            }
            if !eng.has_content() {
                eprintln!("warning: no signature or YARA content loaded; only heuristics will run");
            }
            let report = eng.scan_path(&path);
            let out = if backend_json {
                report.to_backend_json(&format!("cli-{}", Utc::now().timestamp_millis()), "custom")
            } else {
                serde_json::to_value(&report).unwrap()
            };
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            let worst = report
                .results
                .iter()
                .map(|r| r.verdict)
                .fold(0u8, |acc, v| {
                    acc.max(match v {
                        Verdict::Malicious => 2,
                        Verdict::Suspicious => 1,
                        Verdict::Error => 0,
                        Verdict::Clean => 0,
                    })
                });
            Ok(
                if worst == 0 && report.results.iter().any(|r| r.verdict == Verdict::Error) {
                    3
                } else {
                    worst
                },
            )
        }
        Cmd::Quarantine {
            vault,
            key,
            threat,
            file,
        } => {
            let v = Vault::open(&vault, &vault_key(&key)?).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &v.quarantine(&file, &threat).map_err(|e| e.to_string())?
                )
                .unwrap()
            );
            Ok(0)
        }
        Cmd::Restore {
            vault,
            key,
            overwrite,
            id,
        } => {
            let v = Vault::open(&vault, &vault_key(&key)?).map_err(|e| e.to_string())?;
            println!(
                "{}",
                v.restore(&id, overwrite)
                    .map_err(|e| e.to_string())?
                    .display()
            );
            Ok(0)
        }
        Cmd::Features {
            list,
            max_bytes,
            mut paths,
        } => {
            if let Some(l) = list {
                let text = fs::read_to_string(&l).map_err(|e| format!("{}: {e}", l.display()))?;
                paths.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(PathBuf::from),
                );
            }
            let mut errors = 0u8;
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            for p in paths {
                let line = match read_prefix(&p, max_bytes) {
                    Ok((data, sha)) => {
                        let f = ml::extract(&data);
                        serde_json::json!({"path": p.display().to_string(), "sha256": sha,
                            "feature_version": ml::FEATURE_VERSION, "is_pe": f.is_pe, "features": f.values})
                    }
                    Err(e) => {
                        errors = 3;
                        serde_json::json!({"path": p.display().to_string(), "error": e})
                    }
                };
                writeln!(out, "{line}").map_err(|e| e.to_string())?;
            }
            Ok(errors)
        }
        Cmd::FeatureNames => {
            println!(
                "{}",
                serde_json::to_string(&ml::features::feature_names()).unwrap()
            );
            Ok(0)
        }
        Cmd::MlEval { model, top, paths } => {
            let text =
                fs::read_to_string(&model).map_err(|e| format!("{}: {e}", model.display()))?;
            let m = ml::Model::from_json(&text).map_err(|e| e.to_string())?;
            if m.feature_version != ml::FEATURE_VERSION || m.n_features != ml::features::dimension()
            {
                return Err(format!(
                    "model expects feature v{} ({}), engine has v{} ({})",
                    m.feature_version,
                    m.n_features,
                    ml::FEATURE_VERSION,
                    ml::features::dimension()
                ));
            }
            let names = ml::features::feature_names();
            let mut code = 0u8;
            for p in paths {
                let line = match read_prefix(&p, 64 * 1024 * 1024) {
                    Ok((data, sha)) => {
                        let f = ml::extract(&data);
                        let s = m.score(&f.values).map_err(|e| e.to_string())?;
                        let flagged = f.is_pe && s.probability >= m.threshold;
                        if flagged {
                            code = code.max(1);
                        }
                        let tops: Vec<serde_json::Value> = s
                            .contributions
                            .iter()
                            .take(top)
                            .map(|c| {
                                serde_json::json!({
                            "feature": f.describe(c.feature, &names), "index": c.feature,
                            "value": c.value, "contribution": c.contribution})
                            })
                            .collect();
                        serde_json::json!({"path": p.display().to_string(), "sha256": sha, "is_pe": f.is_pe,
                            "raw": s.raw, "probability": s.probability, "threshold": m.threshold,
                            "flagged": flagged, "bias": s.bias, "top_contributions": tops})
                    }
                    Err(e) => {
                        code = code.max(3);
                        serde_json::json!({"path": p.display().to_string(), "error": e})
                    }
                };
                println!("{line}");
            }
            Ok(code)
        }
        Cmd::List { vault, key } => {
            let v = Vault::open(&vault, &vault_key(&key)?).map_err(|e| e.to_string())?;
            let items: Vec<_> = v.list().map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&items).unwrap());
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(4)
        }
    }
}
