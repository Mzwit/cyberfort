"""`cyberfort-ml run --manifest data/manifest.csv --cfscan path/to/cfscan --out runs/<id>`"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .train import Gates, run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cyberfort-ml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="extract, split by time, train, evaluate, export")
    r.add_argument("--manifest", type=Path, required=True)
    r.add_argument("--cfscan", type=Path, required=True)
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--target-fpr", type=float, default=0.001)
    r.add_argument("--rounds", type=int, default=2000)
    r.add_argument("--model-id")
    a = ap.parse_args(argv)
    report = run(
        a.manifest, a.cfscan, a.out, target_fpr=a.target_fpr, gates=Gates(), rounds=a.rounds, model_id=a.model_id
    )
    print(json.dumps({"model_id": report["model_id"], "gates": report["gates"], "test": report["test"]}, indent=2))
    # Non-zero when gates fail so CI or scripts cannot mistake a failing model for a deployable one.
    return 0 if report["gates"]["passed"] else 2


if __name__ == "__main__":
    sys.exit(main())
