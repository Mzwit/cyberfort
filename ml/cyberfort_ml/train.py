"""End-to-end run: extract -> time split -> train -> choose threshold -> evaluate -> gates -> export."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import lightgbm as lgb
import numpy as np

from . import FEATURE_VERSION
from .export import serialise, to_engine_model
from .extract import extract, feature_names
from .manifest import load_dataset_info, load_samples
from .metrics import confusion, roc_auc, threshold_for_fpr
from .split import time_split

DEFAULT_PARAMS = {
    "objective": "binary",
    "learning_rate": 0.05,
    "num_leaves": 64,
    "min_data_in_leaf": 20,
    "feature_fraction": 0.5,
    "bagging_fraction": 0.8,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "verbose": -1,
    "deterministic": True,
    "force_row_wise": True,
    "seed": 1,
    "num_threads": 1,
}


@dataclass(frozen=True)
class Gates:
    """Minimum bar before a model may even be *proposed* for approval."""

    max_test_fpr: float = 0.001
    min_test_recall: float = 0.80
    min_test_auc: float = 0.99
    min_test_benign: int = 10_000
    min_test_malicious: int = 1_000

    def check(self, report: dict, dataset: dict) -> list[str]:
        t = report["test"]
        fails = []
        if t["at_threshold"]["fpr"] > self.max_test_fpr:
            fails.append(f"test FPR {t['at_threshold']['fpr']:.5f} > {self.max_test_fpr}")
        if t["at_threshold"]["recall"] < self.min_test_recall:
            fails.append(f"test recall {t['at_threshold']['recall']:.4f} < {self.min_test_recall}")
        if t["auc"] < self.min_test_auc:
            fails.append(f"test AUC {t['auc']:.4f} < {self.min_test_auc}")
        if t["benign"] < self.min_test_benign:
            fails.append(f"only {t['benign']} benign test samples (< {self.min_test_benign}): FPR not measurable")
        if t["malicious"] < self.min_test_malicious:
            fails.append(f"only {t['malicious']} malicious test samples (< {self.min_test_malicious})")
        if dataset["synthetic"]:
            fails.append("dataset is synthetic: pipeline test only, never deployable")
        if not dataset["commercial_use_approved"]:
            fails.append(f"dataset licence '{dataset['license']}' is not approved for commercial use")
        return fails


def _latency(cfscan: Path, model_path: Path, paths: list[str], limit: int = 200) -> dict:
    """Wall-clock extraction+scoring time per file through the real engine binary."""
    sample = paths[:limit]
    start = time.perf_counter()
    subprocess.run(
        [str(cfscan), "ml-eval", "--model", str(model_path), "--top", "3", *sample], capture_output=True, check=False
    )
    elapsed = time.perf_counter() - start
    return {"files": len(sample), "mean_ms_per_file_incl_process_start": 1000 * elapsed / max(len(sample), 1)}


def run(
    manifest: Path,
    cfscan: Path,
    out: Path,
    target_fpr: float = 0.001,
    gates: Gates | None = None,
    params: dict | None = None,
    rounds: int = 2000,
    model_id: str | None = None,
) -> dict:
    gates = gates or Gates()
    out.mkdir(parents=True, exist_ok=True)
    dataset = load_dataset_info(manifest).as_dict()
    samples = load_samples(manifest)
    table = extract(samples, cfscan)
    names = feature_names(cfscan)
    if len(names) != table.X.shape[1]:
        raise RuntimeError("feature-name count does not match extracted dimension")
    split = time_split(table.first_seen, table.y)
    X, y = table.X, table.y
    p = dict(DEFAULT_PARAMS, **(params or {}))
    dtrain = lgb.Dataset(X[split.train], label=y[split.train], free_raw_data=False)
    dval = lgb.Dataset(X[split.val], label=y[split.val], reference=dtrain)
    booster = lgb.train(
        p, dtrain, num_boost_round=rounds, valid_sets=[dval], callbacks=[lgb.early_stopping(100, verbose=False)]
    )
    best = booster.best_iteration or booster.current_iteration()
    # Re-fit exactly `best` rounds so the exported booster has no trees beyond early stopping.
    booster = lgb.train(p, dtrain, num_boost_round=best)

    pv = booster.predict(X[split.val])
    threshold = threshold_for_fpr(pv[y[split.val] == 0], target_fpr)
    pt = booster.predict(X[split.test])
    yt = y[split.test]
    report = {
        "feature_version": FEATURE_VERSION,
        "dataset": dataset,
        "samples": {"used": len(y), "skipped": len(table.skipped)},
        "split": split.describe(y),
        "params": p,
        "boosting_rounds": int(best),
        "target_fpr": target_fpr,
        "threshold": threshold,
        "validation": {"auc": roc_auc(y[split.val], pv), "at_threshold": confusion(y[split.val], pv, threshold)},
        "test": {
            "auc": roc_auc(yt, pt),
            "benign": int((yt == 0).sum()),
            "malicious": int(yt.sum()),
            "at_threshold": confusion(yt, pt, threshold),
        },
    }
    mid = model_id or f"pe-gbdt-v{FEATURE_VERSION}-{datetime.now(UTC):%Y%m%d%H%M%S}"
    report["model_id"] = mid
    fails = gates.check(report, dataset)
    report["gates"] = {"passed": not fails, "failures": fails, "thresholds": gates.__dict__}
    model = to_engine_model(
        booster,
        mid,
        threshold,
        {
            "dataset": dataset["name"],
            "license": dataset["license"],
            "synthetic": dataset["synthetic"],
            "trained_at": datetime.now(UTC).isoformat(),
            "test": report["test"],
            "gates_passed": not fails,
        },
    )
    text, sha = serialise(model)
    (out / "model.json").write_text(text, encoding="utf-8")
    booster.save_model(str(out / "lightgbm.txt"))
    report["artifact_sha256"] = sha
    report["latency"] = _latency(cfscan, out / "model.json", [table.paths[i] for i in split.test])
    (out / "skipped.json").write_text(json.dumps(table.skipped, indent=1), encoding="utf-8")
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out / "MODEL_CARD.md").write_text(model_card(report, names, booster), encoding="utf-8")
    np.savez_compressed(
        out / "test_set.npz", X=X[split.test], y=yt, p=pt, paths=np.asarray([table.paths[i] for i in split.test])
    )
    return report


def model_card(r: dict, names: list[str], booster: lgb.Booster) -> str:
    gain = booster.feature_importance("gain")
    top = np.argsort(gain)[::-1][:15]
    t, v = r["test"], r["validation"]
    ds = r["dataset"]

    def cm(x: dict) -> str:
        a = x["at_threshold"]
        return f"{a['tp']}/{a['fp']}/{a['fn']}/{a['tn']}"

    verdict = "PASSED" if r["gates"]["passed"] else "FAILED - NOT DEPLOYABLE"
    lines = [
        f"# Model card: {r['model_id']}",
        "",
        f"**Gates: {verdict}**",
        *[f"- {f}" for f in r["gates"]["failures"]],
        "",
        "## Intended use",
        "Static classifier for Windows PE files inside the CYBERFORT engine. A score at or above the threshold",
        "raises a *suspicious* finding only; it never quarantines on its own and never yields *malicious*.",
        "",
        "## Data",
        (
            f"- Dataset: {ds['name']} (licence: {ds['license']}, "
            f"commercial use approved: {ds['commercial_use_approved']}, synthetic: {ds['synthetic']})"
        ),
        f"- Samples used: {r['samples']['used']}, skipped: {r['samples']['skipped']} (see skipped.json)",
        f"- Time split: validation from {r['split']['val_start']}, test from {r['split']['test_start']}",
        f"- Train/val/test: {r['split']['train']}, {r['split']['val']}, {r['split']['test']}",
        "",
        "## Threshold",
        f"Chosen on validation for target FPR {r['target_fpr']}: **{r['threshold']:.6f}**",
        "",
        "## Results (held-out, later-in-time test set)",
        "| metric | validation | test |",
        "|---|---|---|",
        f"| ROC AUC | {v['auc']:.4f} | {t['auc']:.4f} |",
        *[
            f"| {k} | {v['at_threshold'][k]:.4f} | {t['at_threshold'][k]:.4f} |"
            for k in ("precision", "recall", "f1", "fpr")
        ],
        (f"| TP/FP/FN/TN | {cm(v)} | {cm(t)} |"),
        "",
        (
            f"Latency through `cfscan ml-eval` (extraction + scoring, includes one process start): "
            f"{r['latency']['mean_ms_per_file_incl_process_start']:.2f} ms/file over {r['latency']['files']} files."
        ),
        "",
        "## Most important features (total split gain)",
        *[f"{i + 1}. `{names[j]}` ({gain[j]:.1f})" for i, j in enumerate(top) if gain[j] > 0],
        "",
        "## Limitations",
        "- Static features only: packed or encrypted payloads are judged by their wrapper.",
        "- Performance is only as representative as the dataset and drifts over time; re-evaluate on fresh data.",
        "- Explanations in the engine use Saabas path attribution, not SHAP.",
        "",
        f"Artifact sha256: `{r['artifact_sha256']}`",
    ]
    return "\n".join(lines) + "\n"
