"""Pipeline mechanics and engine parity on a SYNTHETIC corpus (see cyberfort_ml/synthetic.py)."""

import json
import subprocess
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pytest

from cyberfort_ml.export import ExportError, to_engine_model
from cyberfort_ml.extract import extract, feature_names
from cyberfort_ml.manifest import ManifestError, load_samples
from cyberfort_ml.metrics import confusion, roc_auc, threshold_for_fpr
from cyberfort_ml.split import SplitError, time_split
from cyberfort_ml.synthetic import write_corpus
from cyberfort_ml.train import Gates, run


@pytest.fixture(scope="module")
def trained(tmp_path_factory, cfscan):
    root = tmp_path_factory.mktemp("corpus")
    manifest = write_corpus(root)
    out = root / "run"
    # Synthetic data cannot meet production sample-size gates; use small ones so the *metric* gates
    # are exercised, and check separately that the synthetic flag alone still blocks deployment.
    gates = Gates(min_test_benign=50, min_test_malicious=50, min_test_auc=0.9, min_test_recall=0.5, max_test_fpr=0.05)
    report = run(manifest, cfscan, out, target_fpr=0.01, gates=gates, rounds=300, model_id="synthetic-test")
    return manifest, out, report


def test_report_is_complete_and_blocked_for_synthetic(trained):
    _, out, r = trained
    assert {"precision", "recall", "f1", "fpr"} <= set(r["test"]["at_threshold"])
    assert 0.5 < r["test"]["auc"] <= 1.0
    assert r["gates"]["passed"] is False
    assert any("synthetic" in f for f in r["gates"]["failures"])
    assert any("commercial use" in f for f in r["gates"]["failures"])
    card = (out / "MODEL_CARD.md").read_text()
    assert "NOT DEPLOYABLE" in card and "synthetic: True" in card
    skipped = json.loads((out / "skipped.json").read_text())
    reasons = {s["reason"] for s in skipped}
    assert "not a PE file" in reasons and "duplicate sha256" in reasons
    assert r["latency"]["files"] > 0


def test_time_split_has_no_leakage(trained):
    _, _, r = trained
    s = r["split"]
    assert s["val_start"] < s["test_start"]
    assert s["train"]["n"] + s["val"]["n"] + s["test"]["n"] == r["samples"]["used"]


def test_engine_matches_lightgbm(trained, cfscan):
    """The Rust evaluator must reproduce LightGBM's probabilities on the same feature vectors."""
    _, out, _ = trained
    data = np.load(out / "test_set.npz")
    booster = lgb.Booster(model_file=str(out / "lightgbm.txt"))
    expected = booster.predict(data["X"])
    np.testing.assert_allclose(expected, data["p"], rtol=0, atol=0)
    paths = [str(p) for p in data["paths"]]
    proc = subprocess.run(
        [str(cfscan), "ml-eval", "--model", str(out / "model.json"), *paths],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode in (0, 1), proc.stderr
    got = {json.loads(line)["path"]: json.loads(line) for line in proc.stdout.splitlines()}
    engine = np.array([got[p]["probability"] for p in paths])
    diff = np.abs(engine - expected).max()
    assert diff < 1e-12, f"engine/LightGBM probability mismatch: {diff}"
    # Saabas attributions are complete: bias + sum = raw score, for one file printed in full.
    one = subprocess.run(
        [str(cfscan), "ml-eval", "--model", str(out / "model.json"), "--top", "100000", paths[0]],
        check=False,
        capture_output=True,
        text=True,
    )
    r = json.loads(one.stdout)
    total = r["bias"] + sum(c["contribution"] for c in r["top_contributions"])
    assert abs(total - r["raw"]) < 1e-9


def test_engine_features_match_pipeline_on_real_pe(cfscan):
    """Real Windows launchers shipped with pip (if present) parse and score without errors."""
    import pip

    exes = sorted(Path(pip.__file__).parent.glob("_vendor/distlib/*.exe"))
    if not exes:
        pytest.skip("no PE files available")
    from datetime import date

    from cyberfort_ml.manifest import Sample

    t = extract([Sample(p, 0, date(2025, 1, 1), "pip") for p in exes], cfscan)
    assert t.X.shape == (len(exes), len(feature_names(cfscan)))
    assert np.isfinite(t.X).all()


def test_export_refuses_unsupported_models():
    rng = np.random.default_rng(0)
    X = rng.normal(size=(200, 4))
    y = (X[:, 0] > 0).astype(int)
    reg = lgb.train({"objective": "regression", "verbose": -1}, lgb.Dataset(X, label=y), 5)
    with pytest.raises(ExportError):
        to_engine_model(reg, "x", 0.5, {})
    Xc = np.c_[X, rng.integers(0, 5, 200)]
    cat = lgb.train(
        {"objective": "binary", "verbose": -1, "min_data_in_leaf": 5},
        lgb.Dataset(Xc, label=y, categorical_feature=[4]),
        20,
    )
    dump = cat.dump_model()
    if any('"=="' in json.dumps(t) for t in dump["tree_info"]):
        with pytest.raises(ExportError):
            to_engine_model(cat, "x", 0.5, {})


def test_metrics():
    y = np.array([0, 0, 0, 1, 1])
    p = np.array([0.1, 0.4, 0.35, 0.8, 0.4])
    assert roc_auc(y, p) == pytest.approx(5.5 / 6)
    c = confusion(y, p, 0.4)
    assert (c["tp"], c["fp"], c["fn"], c["tn"]) == (2, 1, 0, 2)
    benign = np.linspace(0, 1, 1000)
    t = threshold_for_fpr(benign, 0.01)
    assert (benign >= t).mean() <= 0.01
    assert threshold_for_fpr(np.array([0.2, 0.3]), 0.001) > 0.3


def test_manifest_and_split_validation(tmp_path):
    m = tmp_path / "m.csv"
    m.write_text("path,label,first_seen,source\na.exe,2,2025-01-01,x\n")
    with pytest.raises(ManifestError):
        load_samples(m)
    m.write_text("path,label\na.exe,1\n")
    with pytest.raises(ManifestError):
        load_samples(m)
    same_day = np.array([np.datetime64("2025-01-01")] * 10)
    with pytest.raises(SplitError):
        time_split(same_day, np.array([0, 1] * 5))
