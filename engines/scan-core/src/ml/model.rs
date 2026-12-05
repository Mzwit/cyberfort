//! Evaluator for binary gradient-boosted tree ensembles (exported from LightGBM by
//! `ml/cyberfort_ml/export.py`).
//!
//! Split semantics reproduce LightGBM's numerical decision exactly (including its missing-value
//! modes) so the engine's probability matches the training library's to floating-point precision;
//! the pipeline's parity test checks this on every export.
//!
//! Explanations use Saabas path attribution: each split on the decision path credits its feature
//! with the change in the node's expected output. This is cheap and exact in the sense that
//! `bias + sum(contributions) == raw score`, but it is *not* SHAP and is labelled as such.

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub const MODEL_FORMAT: u32 = 1;
const MAX_NODES_PER_TREE: usize = 1 << 16;
const MAX_TREES: usize = 20_000;
const ZERO_THRESHOLD: f64 = 1e-35;

/// LightGBM missing-value handling for a split.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Missing {
    #[default]
    None,
    Zero,
    Nan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    /// Split feature; absent on leaves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub f: Option<usize>,
    #[serde(default)]
    pub t: f64,
    #[serde(default)]
    pub l: usize,
    #[serde(default)]
    pub r: usize,
    /// Default direction for missing values.
    #[serde(default)]
    pub d: bool,
    #[serde(default)]
    pub m: Missing,
    /// Leaf value, or the internal node's expected output (needed for attribution).
    pub v: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tree {
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Model {
    pub format: u32,
    pub model_id: String,
    pub feature_version: u32,
    pub n_features: usize,
    /// Only `binary_logistic` is supported.
    pub objective: String,
    /// Probability at or above which the engine reports a finding. Chosen by the pipeline on a
    /// validation set for a target false-positive rate; recorded in the model card.
    pub threshold: f64,
    #[serde(default)]
    pub base_score: f64,
    pub trees: Vec<Tree>,
    /// Free-form provenance (dataset, metrics, training time, approval). Not used for scoring.
    #[serde(default)]
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Contribution {
    pub feature: usize,
    pub value: f64,
    /// Change in raw score credited to this feature (positive pushes towards malicious).
    pub contribution: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Score {
    pub raw: f64,
    pub probability: f64,
    pub bias: f64,
    /// All features with a non-zero contribution, sorted by descending contribution.
    pub contributions: Vec<Contribution>,
}

impl Model {
    pub fn from_json(s: &str) -> Result<Self> {
        let m: Model =
            serde_json::from_str(s).map_err(|e| Error::Invalid(format!("ml model: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    /// Structural validation so a malformed (even if signed) model cannot index out of bounds or loop.
    pub fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(Error::Invalid(format!("ml model: {m}")));
        if self.format != MODEL_FORMAT {
            return bad(format!("unsupported format {}", self.format));
        }
        if self.objective != "binary_logistic" {
            return bad(format!("unsupported objective {}", self.objective));
        }
        if !(self.threshold > 0.0 && self.threshold < 1.0) {
            return bad("threshold must be in (0, 1)".into());
        }
        if self.trees.is_empty() || self.trees.len() > MAX_TREES {
            return bad(format!("tree count {} out of range", self.trees.len()));
        }
        if !self.base_score.is_finite() {
            return bad("base_score not finite".into());
        }
        for (ti, t) in self.trees.iter().enumerate() {
            if t.nodes.is_empty() || t.nodes.len() > MAX_NODES_PER_TREE {
                return bad(format!("tree {ti}: node count {}", t.nodes.len()));
            }
            for (ni, n) in t.nodes.iter().enumerate() {
                if !n.v.is_finite() {
                    return bad(format!("tree {ti} node {ni}: non-finite value"));
                }
                if let Some(f) = n.f {
                    // Children must come after their parent: guarantees termination.
                    if f >= self.n_features
                        || n.l <= ni
                        || n.r <= ni
                        || n.l >= t.nodes.len()
                        || n.r >= t.nodes.len()
                    {
                        return bad(format!("tree {ti} node {ni}: invalid split"));
                    }
                    if n.t.is_nan() {
                        return bad(format!("tree {ti} node {ni}: NaN threshold"));
                    }
                }
            }
        }
        Ok(())
    }

    fn go_left(n: &Node, x: f64) -> bool {
        let mut x = x;
        if x.is_nan() && n.m != Missing::Nan {
            x = 0.0;
        }
        let missing = match n.m {
            Missing::Zero => (-ZERO_THRESHOLD..=ZERO_THRESHOLD).contains(&x),
            Missing::Nan => x.is_nan(),
            Missing::None => false,
        };
        if missing { n.d } else { x <= n.t }
    }

    pub fn raw_score(&self, x: &[f64]) -> f64 {
        let mut s = self.base_score;
        for t in &self.trees {
            let mut i = 0;
            loop {
                let n = &t.nodes[i];
                match n.f {
                    None => {
                        s += n.v;
                        break;
                    }
                    Some(f) => i = if Self::go_left(n, x[f]) { n.l } else { n.r },
                }
            }
        }
        s
    }

    pub fn score(&self, x: &[f64]) -> Result<Score> {
        if x.len() != self.n_features {
            return Err(Error::Invalid(format!(
                "expected {} features, got {}",
                self.n_features,
                x.len()
            )));
        }
        let mut contrib = vec![0.0f64; self.n_features];
        let mut bias = self.base_score;
        let mut raw = self.base_score;
        for t in &self.trees {
            let mut i = 0;
            bias += t.nodes[0].v;
            loop {
                let n = &t.nodes[i];
                match n.f {
                    None => {
                        raw += n.v;
                        break;
                    }
                    Some(f) => {
                        let next = if Self::go_left(n, x[f]) { n.l } else { n.r };
                        contrib[f] += t.nodes[next].v - n.v;
                        i = next;
                    }
                }
            }
        }
        let mut contributions: Vec<Contribution> = contrib
            .iter()
            .enumerate()
            .filter(|(_, c)| **c != 0.0)
            .map(|(i, c)| Contribution {
                feature: i,
                value: x[i],
                contribution: *c,
            })
            .collect();
        contributions.sort_by(|a, b| b.contribution.total_cmp(&a.contribution));
        Ok(Score {
            raw,
            probability: sigmoid(raw),
            bias,
            contributions,
        })
    }
}

pub fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(v: f64) -> Node {
        Node {
            f: None,
            t: 0.0,
            l: 0,
            r: 0,
            d: false,
            m: Missing::None,
            v,
        }
    }

    fn model(trees: Vec<Tree>) -> Model {
        Model {
            format: 1,
            model_id: "t".into(),
            feature_version: 1,
            n_features: 3,
            objective: "binary_logistic".into(),
            threshold: 0.5,
            base_score: 0.0,
            trees,
            metadata: serde_json::Value::Null,
        }
    }

    fn stump(f: usize, t: f64, lv: f64, rv: f64, m: Missing, d: bool) -> Tree {
        Tree {
            nodes: vec![
                Node {
                    f: Some(f),
                    t,
                    l: 1,
                    r: 2,
                    d,
                    m,
                    v: (lv + rv) / 2.0,
                },
                leaf(lv),
                leaf(rv),
            ],
        }
    }

    #[test]
    fn evaluates_and_attributes() {
        let m = model(vec![
            stump(0, 1.5, -1.0, 2.0, Missing::None, false),
            stump(2, 0.0, 0.5, -0.5, Missing::None, false),
        ]);
        m.validate().unwrap();
        let s = m.score(&[3.0, 0.0, -1.0]).unwrap();
        assert_eq!(s.raw, 2.5);
        assert!((s.probability - sigmoid(2.5)).abs() < 1e-15);
        let total: f64 = s.contributions.iter().map(|c| c.contribution).sum();
        assert!(
            (s.bias + total - s.raw).abs() < 1e-12,
            "Saabas attributions sum to the raw score"
        );
        assert_eq!(s.contributions[0].feature, 0);
        assert_eq!(m.raw_score(&[3.0, 0.0, -1.0]), s.raw);
        // threshold is inclusive on the left, like LightGBM
        assert_eq!(m.raw_score(&[1.5, 0.0, 1.0]), -1.5);
    }

    #[test]
    fn missing_value_modes_match_lightgbm() {
        let nan = model(vec![stump(0, -5.0, 1.0, 2.0, Missing::Nan, true)]);
        assert_eq!(
            nan.raw_score(&[f64::NAN, 0.0, 0.0]),
            1.0,
            "NaN goes default-left"
        );
        let none = model(vec![stump(0, -5.0, 1.0, 2.0, Missing::None, true)]);
        assert_eq!(
            none.raw_score(&[f64::NAN, 0.0, 0.0]),
            2.0,
            "NaN treated as 0.0, 0 > -5 goes right"
        );
        let zero = model(vec![stump(0, 5.0, 1.0, 2.0, Missing::Zero, false)]);
        assert_eq!(
            zero.raw_score(&[0.0, 0.0, 0.0]),
            2.0,
            "zero is missing, default right"
        );
        assert_eq!(zero.raw_score(&[1.0, 0.0, 0.0]), 1.0);
    }

    #[test]
    fn rejects_malformed_models() {
        let mut m = model(vec![stump(0, 1.0, 0.0, 1.0, Missing::None, false)]);
        m.trees[0].nodes[0].l = 0; // self-loop
        assert!(m.validate().is_err());
        let mut m = model(vec![stump(7, 1.0, 0.0, 1.0, Missing::None, false)]);
        assert!(m.validate().is_err(), "feature out of range");
        m = model(vec![stump(0, 1.0, 0.0, 1.0, Missing::None, false)]);
        m.objective = "regression".into();
        assert!(m.validate().is_err());
        m = model(vec![]);
        assert!(m.validate().is_err());
        assert!(m.score(&[0.0]).is_err());
    }
}
