"""Dataset manifest: a CSV describing every labelled sample.

Columns (header required):
  path        file on disk (relative paths resolve against the manifest's directory)
  label       1 = malicious, 0 = benign (no other values; unlabelled samples must be left out)
  first_seen  ISO date (YYYY-MM-DD) the sample was first observed; drives the time-based split
  source      where the sample came from (feed, vendor, internal corpus)

A sidecar `dataset.json` next to the manifest records provenance that gates packaging:
  {"name": "...", "license": "...", "commercial_use_approved": true|false, "synthetic": false,
   "approved_by": "...", "notes": "..."}
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path

REQUIRED = ("path", "label", "first_seen", "source")


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class Sample:
    path: Path
    label: int
    first_seen: date
    source: str


@dataclass(frozen=True)
class DatasetInfo:
    name: str
    license: str
    commercial_use_approved: bool
    synthetic: bool
    approved_by: str | None
    notes: str

    def as_dict(self) -> dict:
        return dict(self.__dict__)


def load_samples(manifest: Path) -> list[Sample]:
    base = manifest.parent
    out: list[Sample] = []
    with manifest.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED if c not in (reader.fieldnames or [])]
        if missing:
            raise ManifestError(f"manifest is missing columns: {', '.join(missing)}")
        for n, row in enumerate(reader, start=2):
            if row["label"] not in ("0", "1"):
                raise ManifestError(f"line {n}: label must be 0 or 1, got {row['label']!r}")
            try:
                seen = date.fromisoformat(row["first_seen"])
            except ValueError as e:
                raise ManifestError(f"line {n}: first_seen: {e}") from None
            p = Path(row["path"])
            out.append(Sample(p if p.is_absolute() else base / p, int(row["label"]), seen, row["source"]))
    if not out:
        raise ManifestError("manifest has no samples")
    return out


def load_dataset_info(manifest: Path) -> DatasetInfo:
    side = manifest.parent / "dataset.json"
    if not side.exists():
        raise ManifestError(f"{side} is required: record the dataset's name, licence and approval")
    d = json.loads(side.read_text(encoding="utf-8"))
    for k in ("name", "license", "commercial_use_approved", "synthetic"):
        if k not in d:
            raise ManifestError(f"dataset.json is missing {k!r}")
    return DatasetInfo(
        name=str(d["name"]),
        license=str(d["license"]),
        commercial_use_approved=bool(d["commercial_use_approved"]),
        synthetic=bool(d["synthetic"]),
        approved_by=d.get("approved_by"),
        notes=str(d.get("notes", "")),
    )
