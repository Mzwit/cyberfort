"""Runs the engine's feature extractor (`cfscan features`) over a manifest."""

from __future__ import annotations

import json
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from . import FEATURE_VERSION
from .manifest import Sample


@dataclass
class FeatureTable:
    X: np.ndarray  # float64 [n, d]
    y: np.ndarray  # int8 [n]
    sha256: list[str]
    first_seen: np.ndarray  # datetime64[D]
    paths: list[str]
    skipped: list[dict] = field(default_factory=list)


def feature_names(cfscan: Path) -> list[str]:
    out = subprocess.run([str(cfscan), "feature-names"], check=True, capture_output=True, text=True)
    return json.loads(out.stdout)


def extract(samples: list[Sample], cfscan: Path, batch: int = 2000) -> FeatureTable:
    """Extracts features for every sample. Non-PE files, unreadable files and duplicate hashes are
    skipped and reported (never silently dropped). A sample whose hash appears with *both* labels is
    a labelling conflict and is dropped entirely."""
    rows: dict[str, dict] = {}
    skipped: list[dict] = []
    by_path = {str(s.path): s for s in samples}
    labels_by_sha: dict[str, set[int]] = {}
    for i in range(0, len(samples), batch):
        chunk = samples[i : i + batch]
        with tempfile.NamedTemporaryFile("w", suffix=".lst", delete=False, encoding="utf-8") as lst:
            lst.write("\n".join(str(s.path) for s in chunk))
        try:
            proc = subprocess.run(
                [str(cfscan), "features", "--list", lst.name], capture_output=True, text=True, check=False
            )
        finally:
            Path(lst.name).unlink(missing_ok=True)
        if proc.returncode not in (0, 3):
            raise RuntimeError(f"cfscan features failed ({proc.returncode}): {proc.stderr.strip()}")
        for line in proc.stdout.splitlines():
            r = json.loads(line)
            s = by_path[r["path"]]
            if "error" in r:
                skipped.append({"path": r["path"], "reason": r["error"]})
                continue
            if r["feature_version"] != FEATURE_VERSION:
                raise RuntimeError(f"cfscan emits feature v{r['feature_version']}, pipeline expects v{FEATURE_VERSION}")
            if not r["is_pe"]:
                skipped.append({"path": r["path"], "reason": "not a PE file"})
                continue
            labels_by_sha.setdefault(r["sha256"], set()).add(s.label)
            if r["sha256"] in rows:
                skipped.append({"path": r["path"], "reason": "duplicate sha256"})
                continue
            rows[r["sha256"]] = {"x": r["features"], "s": s, "sha": r["sha256"]}
    for sha, labels in labels_by_sha.items():
        if len(labels) > 1 and sha in rows:
            skipped.append({"path": str(rows.pop(sha)["s"].path), "reason": "conflicting labels for same sha256"})
    ordered = list(rows.values())
    if not ordered:
        raise RuntimeError("no usable PE samples")
    return FeatureTable(
        X=np.asarray([r["x"] for r in ordered], dtype=np.float64),
        y=np.asarray([r["s"].label for r in ordered], dtype=np.int8),
        sha256=[r["sha"] for r in ordered],
        first_seen=np.asarray([np.datetime64(r["s"].first_seen, "D") for r in ordered]),
        paths=[str(r["s"].path) for r in ordered],
        skipped=skipped,
    )
