//! YARA-X rule scanning. Rules come only from a verified `yara` package.
//!
//! Rule metadata conventions: `threat_name`, `family`, `severity` (info..critical), `description`.

use std::time::Duration;

use crate::error::{Error, Result};
use crate::verdict::{DetectionMethod, Finding, Severity};

pub struct YaraEngine {
    rules: yara_x::Rules,
    version: u64,
    timeout: Duration,
}

impl YaraEngine {
    pub fn compile(version: u64, source: &str, timeout: Duration) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .map_err(|e| Error::Yara(e.to_string()))?;
        Ok(Self {
            rules: compiler.build(),
            version,
            timeout,
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn scan(&self, data: &[u8]) -> Result<Vec<Finding>> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(self.timeout);
        let results = scanner.scan(data).map_err(|e| Error::Yara(e.to_string()))?;
        let mut out = Vec::new();
        for rule in results.matching_rules() {
            let mut threat_name = rule.identifier().to_string();
            let mut family = None;
            let mut severity = Severity::High;
            let mut description = None;
            for (key, value) in rule.metadata() {
                if let yara_x::MetaValue::String(s) = value {
                    match key {
                        "threat_name" => threat_name = s.to_string(),
                        "family" => family = Some(s.to_string()),
                        "severity" => severity = Severity::parse(s).unwrap_or(Severity::High),
                        "description" => description = Some(s.to_string()),
                        _ => {}
                    }
                }
            }
            out.push(Finding {
                method: DetectionMethod::Yara,
                threat_name,
                family,
                severity,
                confidence: 1.0,
                explanation: format!(
                    "Matched YARA rule '{}' (ruleset v{}){}",
                    rule.identifier(),
                    self.version,
                    description.map(|d| format!(": {d}")).unwrap_or_default()
                ),
            });
        }
        Ok(out)
    }
}
