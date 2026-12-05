"""Threshold selection and evaluation metrics (numpy only, no estimator-specific shortcuts)."""

from __future__ import annotations

import numpy as np


def roc_auc(y: np.ndarray, p: np.ndarray) -> float:
    """Mann-Whitney AUC with average ranks for ties."""
    y = np.asarray(y).astype(bool)
    pos, neg = int(y.sum()), int((~y).sum())
    if pos == 0 or neg == 0:
        raise ValueError("AUC needs both classes")
    order = np.argsort(p, kind="mergesort")
    ranks = np.empty(len(p), dtype=np.float64)
    sp = np.asarray(p)[order]
    i = 0
    while i < len(sp):
        j = i
        while j + 1 < len(sp) and sp[j + 1] == sp[i]:
            j += 1
        ranks[order[i : j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    return float((ranks[y].sum() - pos * (pos + 1) / 2.0) / (pos * neg))


def confusion(y: np.ndarray, p: np.ndarray, threshold: float) -> dict:
    y = np.asarray(y).astype(bool)
    pred = np.asarray(p) >= threshold
    tp = int((pred & y).sum())
    fp = int((pred & ~y).sum())
    fn = int((~pred & y).sum())
    tn = int((~pred & ~y).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall, "f1": f1, "fpr": fpr}


def threshold_for_fpr(y_benign_scores: np.ndarray, target_fpr: float) -> float:
    """Lowest threshold whose false-positive rate on these benign scores is <= target_fpr.

    With n benign samples the smallest measurable non-zero FPR is 1/n; when target_fpr < 1/n the
    threshold is placed just above the highest benign score (FPR 0 on this set), and the report says
    the target could not be *measured* at that resolution."""
    s = np.sort(np.asarray(y_benign_scores, dtype=np.float64))[::-1]
    n = len(s)
    if n == 0:
        raise ValueError("no benign validation samples")
    allowed = int(np.floor(target_fpr * n))  # benign samples allowed at or above threshold
    # Threshold must sit strictly above the (allowed)-th highest benign score.
    t = float(np.nextafter(s[allowed], np.inf)) if allowed < n else float(s[-1])
    return min(max(t, 1e-6), 1 - 1e-6)
