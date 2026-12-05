# CYBERFORT ML (Phase 6)

Static classifier for Windows PE files. This directory has the training and evaluation pipeline;
the scoring code is part of the engine (`engines/scan-core/src/ml/`).

## Status

| Part | State |
|---|---|
| Feature extractor v1 (2,354 features, Rust, `cfscan features`) | Implemented and tested |
| Tree-ensemble evaluator with Saabas explanations (Rust) | Implemented and tested |
| Engine loading of signed `ml_model` packages (Rust, C ABI, Windows agent) | Implemented and tested |
| Time-split training, FPR-targeted threshold, metrics, gates, model card, export (Python) | Implemented and tested |
| Engine vs LightGBM parity check | Passes: largest probability difference below 1e-12 |
| Backend registry: register → owner approval → publish | Implemented and tested |
| **A trained production model** | **None.** It needs a labelled malware and benign dataset that is licensed for commercial use. None has been provided yet. |
| APK classifier, behaviour anomaly model | Not started |

All of the pipeline tests use a **synthetic** corpus. That corpus is made of valid but meaningless PE
images with labels from an invented rule, so the tests show that the mechanics work. They say
nothing about detection quality. The gates refuse to approve any model trained on synthetic data.

## How a model reaches endpoints

1. **Dataset.** Write `manifest.csv` (`path,label,first_seen,source`). Next to it, write
   `dataset.json` with the dataset's name, licence, `commercial_use_approved` and `synthetic`.
2. **Train.** Run
   `cyberfort-ml run --manifest data/manifest.csv --cfscan path/to/cfscan --out runs/<id>`.
   - Features come from the engine binary itself, so training and inference cannot drift apart.
   - The split is by `first_seen` date: train on the past, validate, then test on the most recent samples. Hashes are de-duplicated. A sample whose hash appears with both labels is dropped.
   - The threshold is chosen on the validation set for a target FPR (default 0.1%).
   - Metrics are reported on the test set: precision, recall, F1, FPR and ROC AUC, with the confusion matrix and latency.
   - Outputs: `model.json`, `report.json`, `MODEL_CARD.md`, `skipped.json` and `lightgbm.txt`.
   - The command exits with status 2 if any gate fails.
3. **Gates** (defaults are in `train.py`):
   - Test FPR at most 0.1%.
   - Test recall at least 80%.
   - Test AUC at least 0.99.
   - At least 10,000 benign and 1,000 malicious test samples.
   - The dataset is not synthetic and its licence is approved for commercial use.
4. **Register.** Run `cyberfort model-register --run-dir runs/<id>` on the backend. The backend
   recomputes the artifact hash. The model's status is `validated` only if every gate passed.
5. **Approve.** Run `cyberfort model-approve --id <uuid> --approver-email <owner>`. Only an active
   owner can approve. Approval is refused for synthetic data, an unapproved licence or failed gates.
6. **Sign.** Sign offline with
   `cfscan sign --component ml_model --input runs/<id>/model.json ...`. The signing key never
   touches the backend.
7. **Publish.** Run `cyberfort content-publish`. It refuses an `ml_model` package unless its content
   hash matches an approved model. Once published, the model is marked `released`.

## What the engine does with a model

- It scores PE files only, after the signature and YARA checks.
- A score at or above the model's threshold creates a finding with method `ml`, named
  `ML.PE.Suspicious`.
- ML findings are **always `suspicious`, never `malicious`**, whatever the score. So an ML finding
  never triggers automatic quarantine.
- The explanation names the three features that pushed the score up the most, including the real
  import, section or export names behind hashed features.
- Explanations use Saabas path attribution. This is exact: the bias plus the contributions equals
  the raw score. It is **not** SHAP, and the explanation text says so.
- The engine rejects a model in any of these cases:
  - The feature version or dimension differs from the engine's.
  - The structure is malformed, such as out-of-range indices, cycles or non-finite values.
  - The objective is not binary logistic.
  - It is an older version than the installed model (anti-rollback).
  - It is not signed by a trusted key.

## Limitations

- Static features only. Packed or encrypted payloads are judged by their wrapper.
- Feature v1 follows the EMBER feature families but is **not** EMBER-compatible. The parser,
  hashing and bucket sizes differ. So public EMBER or SOREL models and feature files cannot be
  used directly; samples must be re-extracted with `cfscan features`.
- Model quality depends entirely on the dataset, and it degrades over time as malware changes. It
  must be re-evaluated on fresh data before each release.

## Development

```bash
cd engines/scan-core && cargo build --release        # provides target/release/cfscan
cd ../../ml && python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q                                   # 7 tests, includes the parity check
```
