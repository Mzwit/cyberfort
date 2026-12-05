//! Machine-learning static PE classifier support: a fixed, versioned feature extractor and an
//! evaluator for gradient-boosted tree ensembles exported by the `ml/` training pipeline.
//!
//! No model ships with the engine. A model is loaded only from a signed `ml_model` package, and an
//! ML result can raise at most a *suspicious* verdict (see `Finding::verdict`).

pub mod features;
pub mod model;

pub use features::{FEATURE_VERSION, Features, extract};
pub use model::{Contribution, Model, Score};

#[cfg(test)]
mod engine_tests {
    use chrono::{Duration, Utc};

    use crate::heuristics::testpe;
    use crate::signed::{self, Manifest, TrustStore};
    use crate::{DetectionMethod, Engine, EngineConfig, Verdict};

    fn package(sk: &ed25519_dalek::SigningKey, version: u64, content: &str) -> Vec<u8> {
        let now = Utc::now();
        let m = Manifest {
            component: "ml_model".into(),
            channel: "stable".into(),
            version,
            created_at: now,
            expires_at: now + Duration::days(7),
            content_sha256: String::new(),
        };
        signed::sign(sk, "k", m, content)
    }

    /// A hand-built single-stump model on `general.is_pe`: test wiring only, not a detector.
    fn stump_model(feature_version: u32, n_features: usize) -> String {
        let is_pe = super::features::feature_names()
            .iter()
            .position(|n| n == "general.is_pe")
            .unwrap();
        serde_json::json!({
            "format": 1, "model_id": "wiring-test", "feature_version": feature_version, "n_features": n_features,
            "objective": "binary_logistic", "threshold": 0.9,
            "trees": [{"nodes": [{"f": is_pe, "t": 0.5, "l": 1, "r": 2, "v": 0.0}, {"v": -5.0}, {"v": 5.0}]}]
        }).to_string()
    }

    #[test]
    fn signed_model_raises_only_suspicious_with_explanation() {
        let sk = signed::generate_signing_key().unwrap();
        let mut trust = TrustStore::new();
        trust
            .add_key_hex("k", &hex::encode(sk.verifying_key().to_bytes()))
            .unwrap();
        let mut eng = Engine::new(EngineConfig::default(), trust);
        let dim = super::features::dimension();

        // Wrong feature layout is refused.
        assert!(
            eng.load_ml_model(&package(&sk, 1, &stump_model(2, dim)))
                .is_err()
        );
        assert!(
            eng.load_ml_model(&package(&sk, 1, &stump_model(1, dim - 1)))
                .is_err()
        );
        // Unsigned / wrong component refused.
        let mut bad = package(&sk, 1, &stump_model(1, dim));
        let n = bad.len();
        bad[n / 2] ^= 1;
        assert!(eng.load_ml_model(&bad).is_err());
        assert_eq!(
            eng.load_ml_model(&package(&sk, 3, &stump_model(1, dim)))
                .unwrap(),
            3
        );
        assert!(
            eng.load_ml_model(&package(&sk, 2, &stump_model(1, dim)))
                .is_err(),
            "rollback refused"
        );

        let dir = tempfile::tempdir().unwrap();
        let pe = dir.path().join("a.exe");
        std::fs::write(
            &pe,
            testpe::build(&[(".text", 0x6000_0020, vec![0x90; 1024])], 0x1000),
        )
        .unwrap();
        let txt = dir.path().join("b.txt");
        std::fs::write(&txt, b"plain text is never scored by the PE model").unwrap();

        let r = eng.scan_file(&pe);
        let f = r
            .findings
            .iter()
            .find(|f| f.method == DetectionMethod::Ml)
            .expect("ml finding");
        assert_eq!(f.verdict(), Verdict::Suspicious);
        assert!(
            f.confidence > 0.99,
            "even near-certain ML scores stay suspicious"
        );
        assert!(
            f.explanation.contains("general.is_pe") && f.explanation.contains("not SHAP"),
            "{}",
            f.explanation
        );
        assert_ne!(r.verdict, Verdict::Malicious);
        assert_eq!(eng.scan_file(&txt).verdict, Verdict::Clean);
        assert_eq!(eng.scan_path(dir.path()).ml_model_version, Some(3));
    }
}
