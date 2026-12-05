use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

/// Values match the backend's `DETECTION_METHODS` enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum DetectionMethod {
    Signature,
    Yara,
    Heuristic,
    Behaviour,
    Ml,
    Reputation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub method: DetectionMethod,
    pub threat_name: String,
    pub family: Option<String>,
    pub severity: Severity,
    /// 0.0..=1.0
    pub confidence: f32,
    pub explanation: String,
}

impl Finding {
    pub fn verdict(&self) -> Verdict {
        match self.method {
            // Exact-hash and rule matches are definitive; heuristics only ever say "suspicious"
            // unless confidence is very high, which keeps false positives out of auto-quarantine.
            DetectionMethod::Signature | DetectionMethod::Yara => Verdict::Malicious,
            // A statistical model is never sufficient on its own to call a file malicious (and so
            // never triggers automatic quarantine); an analyst or a definitive method must confirm.
            DetectionMethod::Ml => Verdict::Suspicious,
            _ if self.confidence >= 0.95 => Verdict::Malicious,
            _ => Verdict::Suspicious,
        }
    }
}
