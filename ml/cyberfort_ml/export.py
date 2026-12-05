"""Converts a trained LightGBM booster into the engine's tree-ensemble JSON (see
engines/scan-core/src/ml/model.rs). Only plain numerical binary-logistic GBDT models are accepted;
anything the engine cannot evaluate exactly is refused rather than approximated."""

from __future__ import annotations

import hashlib
import json

import lightgbm as lgb

from . import FEATURE_VERSION

MISSING = {"None": "none", "Zero": "zero", "NaN": "nan"}


class ExportError(ValueError):
    pass


def _flatten(tree: dict) -> list[dict]:
    nodes: list[dict] = []

    def walk(n: dict) -> int:
        idx = len(nodes)
        nodes.append({})
        if "leaf_value" in n:
            nodes[idx] = {"v": float(n["leaf_value"])}
            return idx
        if n.get("decision_type") != "<=":
            raise ExportError(
                f"unsupported decision_type {n.get('decision_type')!r} (categorical splits are not supported)"
            )
        mt = MISSING.get(n.get("missing_type", "None"))
        if mt is None:
            raise ExportError(f"unsupported missing_type {n.get('missing_type')!r}")
        node = {
            "f": int(n["split_feature"]),
            "t": float(n["threshold"]),
            "d": bool(n["default_left"]),
            "m": mt,
            "v": float(n["internal_value"]),
        }
        node["l"] = walk(n["left_child"])
        node["r"] = walk(n["right_child"])
        nodes[idx] = node
        return idx

    walk(tree)
    return nodes


def to_engine_model(booster: lgb.Booster, model_id: str, threshold: float, metadata: dict) -> dict:
    dump = booster.dump_model()
    objective = str(dump.get("objective", ""))
    if not objective.startswith("binary"):
        raise ExportError(f"objective must be binary, got {objective!r}")
    if "sigmoid:" in objective and float(objective.split("sigmoid:")[1].split()[0]) != 1.0:
        raise ExportError("only sigmoid:1 is supported")
    if dump.get("num_tree_per_iteration", 1) != 1 or dump.get("num_class", 1) != 1:
        raise ExportError("multiclass models are not supported")
    if dump.get("average_output"):
        raise ExportError("random-forest (average_output) models are not supported")
    trees = [{"nodes": _flatten(t["tree_structure"])} for t in dump["tree_info"]]
    return {
        "format": 1,
        "model_id": model_id,
        "feature_version": FEATURE_VERSION,
        "n_features": int(dump["max_feature_idx"]) + 1,
        "objective": "binary_logistic",
        "threshold": float(threshold),
        "base_score": 0.0,
        "trees": trees,
        "metadata": metadata,
    }


def serialise(model: dict) -> tuple[str, str]:
    """Returns (json_text, sha256). repr-exact floats: json uses the shortest round-trip form."""
    text = json.dumps(model, separators=(",", ":"), allow_nan=False)
    return text, hashlib.sha256(text.encode()).hexdigest()
