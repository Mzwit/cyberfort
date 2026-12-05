//! Behavioural ransomware detection over a stream of file-system events.
//!
//! The Windows service feeds events from the minifilter / ETW (post-write with sampled entropy,
//! renames, deletes); the logic is platform-neutral and unit-tested with harmless simulated streams.
//! Signals: many *existing* user files overwritten with high-entropy data in a short window,
//! extension-changing renames, ransom-note fan-out, and tampering with canary (decoy) files.
//! Creating new high-entropy files (unzipping photos, downloads) is deliberately not counted.

use std::collections::{HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::verdict::Severity;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FsOp {
    /// `existed`: the file existed before this write (overwrite rather than create).
    Write {
        entropy: f32,
        existed: bool,
    },
    Rename {
        to: String,
    },
    Delete,
    Create,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsEvent {
    pub ts_ms: u64,
    pub pid: u32,
    pub process: String,
    pub path: String,
    pub op: FsOp,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub window_ms: u64,
    pub min_overwritten_files: usize,
    pub high_entropy: f32,
    pub min_ext_renames: usize,
    pub min_note_dirs: usize,
    pub alert_threshold: f32,
    pub canary_paths: HashSet<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            window_ms: 30_000,
            min_overwritten_files: 20,
            high_entropy: 7.5,
            min_ext_renames: 10,
            min_note_dirs: 3,
            alert_threshold: 0.7,
            canary_paths: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub pid: u32,
    pub process: String,
    pub severity: Severity,
    pub confidence: f32,
    pub files_affected: usize,
    pub reasons: Vec<String>,
}

#[derive(Default)]
struct Window {
    events: VecDeque<FsEvent>,
    alerted: bool,
}

pub struct Detector {
    cfg: Config,
    per_pid: HashMap<u32, Window>,
}

const NOTE_HINTS: &[&str] = &[
    "readme",
    "decrypt",
    "restore",
    "recover",
    "how_to",
    "how-to",
    "ransom",
    "help_your_files",
];

fn ext(p: &str) -> String {
    let name = p.rsplit(['/', '\\']).next().unwrap_or(p);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

fn dir_and_name(p: &str) -> (&str, String) {
    match p.rfind(['/', '\\']) {
        Some(i) => (&p[..i], p[i + 1..].to_ascii_lowercase()),
        None => ("", p.to_ascii_lowercase()),
    }
}

impl Detector {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            per_pid: HashMap::new(),
        }
    }

    /// Feed one event; returns an alert the first time a process crosses the threshold.
    pub fn observe(&mut self, ev: FsEvent) -> Option<Alert> {
        let canary_hit = self.cfg.canary_paths.contains(&ev.path)
            && matches!(
                ev.op,
                FsOp::Write { .. } | FsOp::Rename { .. } | FsOp::Delete
            );
        let w = self.per_pid.entry(ev.pid).or_default();
        if w.alerted {
            return None;
        }
        let cutoff = ev.ts_ms.saturating_sub(self.cfg.window_ms);
        while w.events.front().is_some_and(|e| e.ts_ms < cutoff) {
            w.events.pop_front();
        }
        w.events.push_back(ev.clone());

        if canary_hit {
            w.alerted = true;
            return Some(Alert {
                pid: ev.pid,
                process: ev.process,
                severity: Severity::Critical,
                confidence: 0.95,
                files_affected: 1,
                reasons: vec![format!(
                    "modified decoy file {} that no legitimate program uses",
                    ev.path
                )],
            });
        }

        let mut overwritten = HashSet::new();
        let mut high_entropy_overwrites = 0usize;
        let mut ext_renames = 0usize;
        let mut note_dirs: HashMap<String, HashSet<&str>> = HashMap::new();
        for e in &w.events {
            match &e.op {
                FsOp::Write {
                    entropy,
                    existed: true,
                } => {
                    if overwritten.insert(e.path.as_str()) && *entropy >= self.cfg.high_entropy {
                        high_entropy_overwrites += 1;
                    }
                }
                FsOp::Rename { to } if ext(&e.path) != ext(to) => ext_renames += 1,
                FsOp::Create => {
                    let (dir, name) = dir_and_name(&e.path);
                    if NOTE_HINTS.iter().any(|h| name.contains(h)) {
                        note_dirs.entry(name).or_default().insert(dir);
                    }
                }
                _ => {}
            }
        }
        let mut reasons = Vec::new();
        let mut keep = 1.0f32;
        if overwritten.len() >= self.cfg.min_overwritten_files
            && high_entropy_overwrites as f32 / overwritten.len() as f32 >= 0.6
        {
            keep *= 1.0 - 0.6;
            reasons.push(format!(
                "overwrote {} existing files within {}s, {} of them with encrypted-looking (high-entropy) data",
                overwritten.len(), self.cfg.window_ms / 1000, high_entropy_overwrites
            ));
        }
        if ext_renames >= self.cfg.min_ext_renames {
            keep *= 1.0 - 0.45;
            reasons.push(format!(
                "renamed {ext_renames} files to a different extension"
            ));
        }
        if let Some((name, dirs)) = note_dirs.iter().max_by_key(|(_, d)| d.len()) {
            if dirs.len() >= self.cfg.min_note_dirs {
                keep *= 1.0 - 0.35;
                reasons.push(format!(
                    "dropped '{name}' into {} folders (ransom-note pattern)",
                    dirs.len()
                ));
            }
        }
        let score = 1.0 - keep;
        if score >= self.cfg.alert_threshold {
            w.alerted = true;
            return Some(Alert {
                pid: ev.pid,
                process: ev.process,
                severity: Severity::Critical,
                confidence: (score * 100.0).round() / 100.0,
                files_affected: overwritten.len().max(ext_renames),
                reasons,
            });
        }
        None
    }

    /// Forget a process (exited or confirmed benign by the user).
    pub fn reset(&mut self, pid: u32) {
        self.per_pid.remove(&pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(ts: u64, pid: u32, path: &str, op: FsOp) -> FsEvent {
        FsEvent {
            ts_ms: ts,
            pid,
            process: format!("proc{pid}.exe"),
            path: path.into(),
            op,
        }
    }

    #[test]
    fn simulated_ransomware_is_detected() {
        // Harmless simulation: only events are generated; no files are touched.
        let mut d = Detector::new(Config::default());
        let mut alert = None;
        for i in 0..40u64 {
            let p = format!("C:\\Users\\a\\Documents\\dir{}\\report{i}.docx", i % 5);
            alert = alert.or(d.observe(ev(
                i * 200,
                7,
                &p,
                FsOp::Write {
                    entropy: 7.97,
                    existed: true,
                },
            )));
            alert = alert.or(d.observe(ev(
                i * 200 + 50,
                7,
                &p,
                FsOp::Rename {
                    to: format!("{p}.locked"),
                },
            )));
            if i % 8 == 0 {
                let note = format!("C:\\Users\\a\\Documents\\dir{}\\HOW_TO_DECRYPT.txt", i / 8);
                alert = alert.or(d.observe(ev(i * 200 + 60, 7, &note, FsOp::Create)));
            }
        }
        let a = alert.expect("ransomware behaviour must be detected");
        assert_eq!(a.pid, 7);
        assert!(a.confidence >= 0.7);
        assert!(!a.reasons.is_empty());
    }

    #[test]
    fn extracting_photos_is_not_ransomware() {
        let mut d = Detector::new(Config::default());
        for i in 0..500u64 {
            let p = format!("C:\\Users\\a\\Pictures\\holiday\\IMG_{i:04}.jpg");
            assert!(d.observe(ev(i * 10, 9, &p, FsOp::Create)).is_none());
            assert!(
                d.observe(ev(
                    i * 10 + 1,
                    9,
                    &p,
                    FsOp::Write {
                        entropy: 7.98,
                        existed: false
                    }
                ))
                .is_none()
            );
        }
    }

    #[test]
    fn editor_saving_documents_is_not_ransomware() {
        let mut d = Detector::new(Config::default());
        for i in 0..100u64 {
            let p = format!("C:\\src\\proj\\file{}.rs", i % 30);
            // save-via-temp-and-rename keeps the extension
            assert!(
                d.observe(ev(
                    i * 100,
                    3,
                    &p,
                    FsOp::Write {
                        entropy: 4.8,
                        existed: true
                    }
                ))
                .is_none()
            );
            assert!(
                d.observe(ev(
                    i * 100 + 5,
                    3,
                    &format!("{p}.tmp"),
                    FsOp::Rename {
                        to: format!("{p}.tmp2")
                    }
                ))
                .is_none()
            );
        }
    }

    #[test]
    fn slow_activity_outside_window_does_not_alert() {
        let mut d = Detector::new(Config::default());
        for i in 0..100u64 {
            let p = format!("C:\\data\\f{i}.xlsx");
            // one high-entropy overwrite every 10 s: never 20 within 30 s
            assert!(
                d.observe(ev(
                    i * 10_000,
                    4,
                    &p,
                    FsOp::Write {
                        entropy: 7.9,
                        existed: true
                    }
                ))
                .is_none()
            );
        }
    }

    #[test]
    fn canary_touch_alerts_immediately() {
        let mut cfg = Config::default();
        cfg.canary_paths
            .insert("C:\\Users\\a\\Documents\\~cyberfort_canary.docx".into());
        let mut d = Detector::new(cfg);
        let a = d.observe(ev(
            1,
            11,
            "C:\\Users\\a\\Documents\\~cyberfort_canary.docx",
            FsOp::Write {
                entropy: 8.0,
                existed: true,
            },
        ));
        assert_eq!(a.unwrap().severity, Severity::Critical);
        // only one alert per process
        assert!(
            d.observe(ev(
                2,
                11,
                "C:\\Users\\a\\Documents\\~cyberfort_canary.docx",
                FsOp::Delete
            ))
            .is_none()
        );
    }
}
